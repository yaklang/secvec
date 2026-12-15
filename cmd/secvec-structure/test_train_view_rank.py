"""Synthetic checks for whole-value interpretation training."""

import hashlib
import json
import struct
import tempfile
import unittest
from pathlib import Path

from test_train_field_rank import HAS_ML, digest

if HAS_ML:
    import numpy as np
    from threadpoolctl import threadpool_limits

    import train_view_rank as V


@unittest.skipUnless(HAS_ML, "requires the offline training environment")
class ViewTraining(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name, "values.bin")
        self.manifest = self.path.with_suffix(".jsonl")
        self.rows = np.zeros(244, dtype=V.ROW)
        self.labels = []
        for i, r in enumerate(self.rows):
            parent = {240: 0, 241: 1, 243: 242}.get(i, i)
            fit = parent < 240
            y = int(fit and parent % 3 == 0)
            item = {
                "id": i,
                "role": "fit" if fit else "calibrate",
                "sha256": digest(i),
                "group": str(parent),
                "y": y,
                "parent": digest(parent),
                "encoding": 0,
            }
            if fit:
                item.update(fold=parent % 2, stratum="one")
            r["meta"] = i, 8, 0, 1, 7, 0, 1, 0
            r["digest"] = bytes.fromhex(digest(i))
            r["complete"] = 127
            v = r["views"]
            v["x"][:, 44:48] = 1
            v["error"] = -1
            v["bytes"] = v["mapped"] = 8
            if i == parent:
                v["x"][0, 279] = y
            else:
                r["meta"][1] = 10
                v["bytes"][0] = v["mapped"][0] = 10
                v["x"][0, 14] = 0.1
                v["x"][1, 279] = y
                r["candidates"] = r["terminal"] = 2 if fit else 6
                item["encoding"] = 1 if fit else None
            self.labels.append(item)

    def read(self):
        self.path.write_bytes(b"SVSI0001" + self.rows.tobytes())
        self.manifest.write_text(
            "\n".join(map(json.dumps, self.labels)), encoding="utf-8"
        )
        return V.read_rows(self.path, self.manifest)

    def test_views_and_owners(self):
        self.assertEqual(V.ROW.itemsize, 11480)
        d = self.read()
        x, ref, train, cal, original, *_ = V.design(d, "roles")
        self.assertEqual(x.shape, (242, len(V.PRESETS["roles"])))
        self.assertEqual(ref.shape[0], 3)
        self.assertEqual(train[-2:].tolist(), [0, 1])
        self.assertEqual(cal.tolist(), [242] * 3)
        self.assertEqual(original.sum(), 240)
        self.assertEqual(x[240, V.PRESETS["roles"] == V.VALUE + 279].item(), 1)
        self.assertAlmostEqual(x[240, V.PRESETS["roles"] == V.RAW + 14].item(), 0.1)
        for preset in V.PRESETS.values():
            self.assertEqual(len(np.unique(preset)), len(preset))
            self.assertTrue(np.all((0 <= preset) & (preset < V.WIDTH)))

    def test_lineage(self):
        for i, fields in (
            (240, {"parent": digest(2)}),
            (240, {"encoding": 2}),
            (1, {"group": "0"}),
            (240, {"y": 0}),
            (241, {"fold": 0}),
            (242, {"group": "1"}),
            (242, {"y": 1}),
            (243, {"encoding": 1}),
            (243, {"role": "validation"}),
        ):
            old = self.labels[i]
            self.labels[i] = {**old, **fields}
            with self.assertRaises(ValueError):
                self.read()
            self.labels[i] = old

    def test_integrity(self):
        r = self.rows[240]
        for a, i, value in (
            (r["views"]["x"], (1, 279), 0),
            (r["views"]["x"], (3, 32), np.nan),
            (r["views"]["error"], 1, 3),
            (r["views"]["status"], 1, 16),
            (r["views"]["mapped"], 1, 5),
            (r["views"]["x"], (1, 46), 0),
            (r["meta"], 2, 4),
            (r["meta"], 3, 2),
            (r, "candidates", 6),
            (r, "terminal", 0),
        ):
            before = a[i]
            a[i] = value
            with self.assertRaises(ValueError):
                self.read()
            a[i] = before

    def test_ensemble(self):
        d = self.read()
        for seeds in ([], [12, 12, 3], [1, 2], [-1]):
            with self.assertRaises(ValueError):
                V.train(d, "roles", seeds, False)
        with threadpool_limits(limits=1):
            b, stats = V.train(d, "roles", [12, 71, 86], False)
        self.assertEqual(b[:12], struct.pack("<8sI", b"SVVRNK01", 3))
        self.assertEqual(hashlib.sha256(b[:-32]).digest(), b[-32:])
        offset = 12
        for report in stats:
            self.assertEqual(report["fit_parents"], 240)
            self.assertEqual(report["positives"], 80)
            self.assertEqual(report["calibration_parents"], 1)
            self.assertEqual(sorted(report["cuts"]), list(report["cuts"]))
            (n,) = struct.unpack_from("<I", b, offset)
            member = b[offset + 4 : offset + 4 + n]
            self.assertEqual(member[:10], struct.pack("<8sH", b"SVVROL01", V.WIDTH))
            self.assertEqual(hashlib.sha256(member[:-32]).digest(), member[-32:])
            offset += 4 + n
        self.assertEqual(offset, len(b) - 32)
