"""Regression checks for the optional training tool. No corpus required."""

import hashlib
import importlib.util
import json
import math
import struct
import tempfile
import unittest
from pathlib import Path

HAS_ML = all(importlib.util.find_spec(n) for n in ("numpy", "sklearn", "threadpoolctl"))
if HAS_ML:
    import numpy as np

    import train_rank as trainer


@unittest.skipUnless(HAS_ML, "requires the offline training environment")
class RankTraining(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name, "input.bin")
        self.manifest = self.path.with_suffix(".jsonl")

    def sample(self, edits=None, *, flags=0, retained=1, split=1, value=0.25, first=1):
        a = bytearray(b"SVSP0003")
        docs = []
        for i in range(4):
            digest = hashlib.sha256(bytes([i])).digest()
            a.extend(
                struct.pack("<8I32s", i, 1, flags, 2, 2, 1, retained, split, digest)
            )
            v = np.zeros(128 + 2 * 128 + 2 * 96, "<f4")
            v[0] = value
            v[87] = 0.5
            v[88:384] = 0.75
            v[384 + 92] = first
            v[384 + 95] = 0.125
            v[-96:] = 1
            a.extend(v.tobytes())
            d = {
                "id": i,
                "role": "fit" if i < 3 else "calibrate",
                "fold": i,
                "y": i % 2 if i < 3 else 0,
                "group": f"g{i}",
                "sha256": digest.hex(),
                "stratum": "a",
            }
            if edits and i in edits:
                d.update(edits[i])
            docs.append(d)
        self.path.write_bytes(a)
        self.manifest.write_text(
            "".join(json.dumps(d) + "\n" for d in docs), encoding="utf-8"
        )

    def read(self):
        return trainer.read_rows(self.path, self.manifest)

    def test_only_selected_projection(self):
        self.sample(flags=2)
        x, y, fold, strata = self.read()
        self.assertEqual(x.shape, (4, 184))
        self.assertEqual(y.tolist(), [0, 1, 0, 0])
        self.assertEqual(fold.tolist(), [0, 1, 2, -1])
        self.assertEqual(strata.tolist(), ["a", "a", "a", ""])
        self.assertEqual(np.flatnonzero(x[0]).tolist(), [0, 87, 180, 183])
        self.assertEqual(x[0, 183], 0.125)

    def test_identity_and_partitions(self):
        for changes in [
            {0: {"id": 2}},
            {0: {"y": True}},
            {1: {"role": "develop"}},
            {3: {"y": 1}},
            {0: {"sha256": ""}},
            {2: {"fold": -1}},
            {0: {"group": "g2"}},
            {2: {"group": "g3"}},
            {2: {"group": ""}},
        ]:
            with self.subTest(changes=changes):
                self.sample(changes)
                with self.assertRaises(ValueError):
                    self.read()
        for bad in [
            {"retained": 0},
            {"first": 0},
            {"flags": 4},
            {"split": 2},
            {"value": math.inf},
        ]:
            self.sample(**bad)
            with self.assertRaises(ValueError):
                self.read()
        self.sample()
        blob = self.path.read_bytes()
        for b in [blob[:-1], blob + blob[8:], b"SVSP0002" + blob[8:], b"SVSP0003"]:
            self.path.write_bytes(b)
            with self.assertRaises(ValueError):
                self.read()
        self.sample()
        self.manifest.write_bytes(self.manifest.read_bytes() * 2)
        with self.assertRaises(ValueError):
            self.read()
        self.sample()
        # Alter both identifiers to forge a second appearance of the
        # same digest under another group.
        lines = self.manifest.read_text().splitlines()
        self.sample({1: {"sha256": json.loads(lines[0])["sha256"]}})
        b = bytearray(blob)
        stride = (len(b) - 8) // 4
        b[40 + stride : 72 + stride] = b[40:72]
        self.path.write_bytes(b)
        with self.assertRaisesRegex(ValueError, "duplicate content"):
            self.read()

    def test_oof_and_serialization(self):
        n = 96
        x = np.zeros((n, 184), dtype="f4")
        fold = np.arange(n) // 24
        fold[fold == 3] = -1
        y = (np.arange(n) % 2) * (fold >= 0)
        labels = np.array(["s"] * n)
        train = fold >= 0
        for f in [np.where(train, 0, -1), np.maximum(fold, 0)]:
            with self.assertRaises(ValueError):
                trainer.fit(x, y, f, labels, "pairs", 86)
        with self.assertRaises(ValueError):
            trainer.balance(np.zeros(n), labels)
        for same in [True, False]:
            if not same:
                x[:, 104] = y
            with trainer.threadpool_limits(limits=1):
                m, cuts, margin = trainer.fit(x, y, fold, labels, "pairs", 86)
                blob = trainer.encode(m, trainer.PRESETS["pairs"], cuts)
            self.assertEqual(list(cuts), sorted(cuts))
            self.assertTrue(np.all(margin[~train] < cuts[2]))
            self.assertTrue(np.all(margin[y == 1] >= cuts[0]))
            self.assertEqual(hashlib.sha256(blob[:-32]).digest(), blob[-32:])
            self.assertEqual(struct.unpack_from("<8sHH", blob), (b"SVPRNK01", 184, 64))
            self.assertEqual(struct.unpack_from("<ddd", blob, 20), cuts)
            if same:
                self.assertEqual(cuts[2], math.nextafter(max(margin[~train]), math.inf))
            else:
                self.assertEqual(cuts[1], cuts[2])
                self.assertEqual(blob[45], 104)
                x[~train, 104] = 1
                with trainer.threadpool_limits(limits=1):
                    b, _, q = trainer.fit(x, y, fold, labels, "pairs", 86)
                np.testing.assert_array_equal(margin[train], q[train])
                self.assertEqual(
                    blob, trainer.encode(b, trainer.PRESETS["pairs"], cuts)
                )


if __name__ == "__main__":
    unittest.main()
