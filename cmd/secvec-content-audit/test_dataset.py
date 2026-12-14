import hashlib
import json
import tempfile
import unittest
from pathlib import Path

import numpy as np
from dataset import KEYS, join, read_exclusions


class ContentTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.p = Path(folder.name) / "example"
        self.p.mkdir()
        self.doc = [
            dict(
                id=i,
                split="train",
                bytes=size,
                y=0,
                labels=["source"],
                auxiliary_labels=["sql"],
                **{key: key + str(i) for key in KEYS},
            )
            for i, size in enumerate([13, 40, 4])
        ]
        for row in self.doc:
            row["sha256"] = hashlib.sha256(str(row["id"]).encode()).hexdigest()
        self.side = self.p / "train.content.jsonl"
        self.meta = self.p / "train.content.meta.json"
        self.write_side()
        self.stages = {}
        self.matrix("payload", 136, [0, 1, 1, 2], [0, 0, 1, 0], [13, 18, 22, 4])
        self.matrix("content", 96, [0, 1, 1, 2], [0, 0, 1, 0], [13, 18, 22, 4])
        self.matrix("index", 0, [0, 1, 2], [-1, -1, -1], [13, 40, 4])
        self.seen = {key: {} for key in KEYS}

    def write_side(self):
        b = b"".join(json.dumps(r).encode() + b"\n" for r in self.doc)
        self.side.write_bytes(b)
        self.meta.write_text(
            json.dumps(
                {
                    "split": "train",
                    "rows": len(self.doc),
                    "base_sha256": "dataset",
                    "sha256": hashlib.sha256(b).hexdigest(),
                }
            )
        )

    def matrix(self, stage, width, seq, field, size):
        a = np.zeros(
            len(seq),
            dtype=[
                ("seq", "<u4"),
                ("id", "<u4"),
                ("field", "<i4"),
                ("size", "<u4"),
                ("location", "u1"),
                ("container", "u1"),
                ("label", "u1"),
                ("reserved", "u1"),
                ("flags", "<u4"),
                ("x", "<f4", (width,)),
            ],
        )
        a["seq"] = a["id"] = seq
        a["field"] = field
        a["size"] = size
        a["label"] = 0 if stage == "index" else 255
        b = a.tobytes()
        (self.p / (stage + ".bin")).write_bytes(b)
        self.stages[stage] = {
            "width": width,
            "rows": len(seq),
            "sha256": hashlib.sha256(b).hexdigest(),
        }
        (self.p / "manifest.json").write_text(
            json.dumps(
                {
                    "version": 1,
                    "mode": "payload",
                    "input_sha256": "dataset",
                    "stages": self.stages,
                }
            )
        )

    def project(self, exclusions=None):
        return join(
            self.p, self.side, ["source", "sql", "log"], "train", self.seen, exclusions
        )

    def test_single_segments_and_exclusions(self):
        path = self.p / "excluded.jsonl"
        row = {
            "dataset": "example",
            "id": 0,
            "source": "project0",
            "sha256": self.doc[0]["sha256"],
            "y": 0,
            "reason": "upstream_dev",
        }
        path.write_text(json.dumps(row) + "\n")
        rules = read_exclusions(path, ["example"])
        data, audit = self.project(rules)
        self.assertFalse(rules)
        self.assertEqual((audit["used"], audit["excluded"]), (1, 1))
        self.assertEqual(data[2].tolist(), [[1, -1, 0]])
        self.assertEqual(data[3].tolist(), ["project2"])
        path.write_text((json.dumps(row) + "\n") * 2)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            read_exclusions(path, ["example"])
        with self.assertRaisesRegex(ValueError, "exclusion"):
            self.project({("example", 0): ("project0", "mismatch", 0)})

    def test_isolation_and_coverage(self):
        self.seen["project"]["project1"] = "validation"
        with self.assertRaisesRegex(ValueError, "partitions"):
            self.project()
        self.seen["project"].clear()
        self.doc[0]["partition"] = "project_test"
        self.write_side()
        with self.assertRaisesRegex(ValueError, "annotation"):
            self.project()
        for stage, width in [("payload", 136), ("content", 96)]:
            self.matrix(stage, width, [0, 1, 1, 2], [0, 0, 1, 0], [13, 18, 21, 4])
        with self.assertRaisesRegex(ValueError, "coverage"):
            self.project()
