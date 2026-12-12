"""Membership is at the source-frame level, including segmented inputs."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import numpy as np
from fit import ROW, excluded, family_factors, fit, project, read_exclusions


class MembershipTest(unittest.TestCase):
    def test_family_weights_are_bounded_and_id_aligned(self):
        ids = [7, 8, 10, 11, 12, 16, 20]
        y = [1, 0, 1, 1, 0, 1, 1]
        labels = {"10": "b", "20": "a", "7": "a", "16": "a", "11": "a"}
        w = family_factors(ids, y, json.dumps(labels))
        self.assertAlmostEqual(w.mean(), 1.0)
        self.assertEqual(w[1], 2 * w[0])
        self.assertEqual(w[0], w[-1])
        labels = {str(i): "a" for i in range(100)}
        labels["99"] = "b"
        w = family_factors(range(100), [1] * 100, json.dumps(labels))
        self.assertLessEqual(w.max() / w.min(), 4)
        for bad in ({}, {"7": "x"}, {"8": "x", "7": "b"}, {"7": "", "10": "b"}, []):
            with self.assertRaisesRegex(ValueError, "family"):
                family_factors(ids[:3], y[:3], json.dumps(bad))
        sample = [(np.zeros((3, 136)), np.array([1, 1, 0]), np.ones(3), {})]
        with self.assertRaisesRegex(ValueError, "weights"):
            fit(sample, w[:1])

    def test_excluded_segments_have_no_weight(self):
        data = np.zeros(6, ROW)
        data["id"] = [9, 9, 11, 11, 11, 17]
        data["x"][:, 0] = np.arange(6)
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "input.bin"
            p.touch()
            with patch("fit.subprocess.run") as run:
                run.return_value.stdout = b"SVCTXF01" + data.tobytes()
                args = ("encoder", p, [9, 11, 17], [0, 0, 0], ["a", "a", "b"])
                x, _, w, receipt = project(*args, keep=[True, False, True])
                self.assertEqual(x[:, 0].tolist(), [0, 1, 5])
                self.assertEqual(w.tolist(), [1, 1, 2])
                self.assertEqual(receipt["kept_segments"], 3)
                self.assertEqual(receipt["excluded"], 1)
                with self.assertRaisesRegex(ValueError, "membership"):
                    project(*args, keep=[False] * 3)
                data["y"][3] = 1
                run.return_value.stdout = b"SVCTXF01" + data.tobytes()
                with self.assertRaisesRegex(ValueError, "labels"):
                    project(*args, keep=[True, False, True])

    def test_key_is_bound_to_source_digest_and_label(self):
        entry = {
            "dataset": "v1",
            "source": "project",
            "sha256": "a" * 64,
            "id": 3,
            "y": 0,
            "reason": "near",
        }
        row = {"source_id": "project", "sha256": entry["sha256"], "id": 3, "y": 0}
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "receipt.jsonl"
            p.write_text(json.dumps(entry) + "\n")
            rules = read_exclusions(p, ["v1"])
            self.assertFalse(excluded(rules, "v2", row, "source_id"))
            for bad in ({"y": 1}, {"source_id": "other"}, {"sha256": "b" * 64}):
                with self.assertRaisesRegex(ValueError, "exclusion"):
                    excluded(rules, "v1", {**row, **bad}, "source_id")
            self.assertTrue(excluded(rules, "v1", row, "source_id"))
            self.assertFalse(rules)
            p.write_text(json.dumps({**entry, "split": "validation"}) + "\n")
            with self.assertRaisesRegex(ValueError, "training"):
                read_exclusions(p, ["v1"])
            for bad in (
                {"id": True},
                {"id": -1},
                {"id": 1 << 32},
                {"y": False},
                {"y": 0.0},
                {"source": ""},
                {"reason": " "},
                {"sha256": "abc"},
                {"sha256": "g" * 64},
            ):
                p.write_text(json.dumps({**entry, **bad}) + "\n")
                with self.assertRaisesRegex(ValueError, "exclusion"):
                    read_exclusions(p, ["v1"])


if __name__ == "__main__":
    unittest.main()
