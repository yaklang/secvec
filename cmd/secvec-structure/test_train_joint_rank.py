"""Synthetic controls for joint document and HTTP value ranking."""

import hashlib
import json
import struct
import tempfile
import unittest
from pathlib import Path

from test_train_field_rank import HAS_ML, digest

if HAS_ML:
    import numpy as np

    import train_joint_rank as J


@unittest.skipUnless(HAS_ML, "requires the offline training environment")
class JointTraining(unittest.TestCase):
    def test_profile_and_selection(self):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td, "slots.bin")
            desc = f.with_suffix(".jsonl")
            parents = [digest(0), digest(1)]
            desc.write_text(
                json.dumps(
                    {
                        "id": 0,
                        "role": "fit",
                        "sha256": digest(3),
                        "field": 1,
                        "parent": parents[0],
                        "views": [digest(0)],
                    }
                ),
                encoding="utf-8",
            )
            head = bytearray(struct.pack("<8s4I", b"SVSK0001", 2, 115, 4160, 3780))
            frame = bytearray(4184)
            struct.pack_into("<4I", frame, 0, 0, 50, 1, 2)
            frame[32:64] = bytes.fromhex(digest(3))
            struct.pack_into("<2I", frame, 4160, 2, 2)
            rows = np.zeros(2, dtype=J.features.SLOT)
            rows["flags"] = 33
            rows["index"][1] = 1
            rows["component"] = 1
            rows["param"][0] = 0.375
            rows["seq"][1, 92] = 1
            rows["seq"][1, 16] = 0.25
            rows["profile"][1, 44:48] = 1
            rows["profile"][1, 20] = 0.5
            rows["profile"][1, 43] = 1
            rows["profile"][1, 48] = 0.5
            rows["profile"][1, 80] = 0.625
            rows["markup"][1, 0, 0] = 1
            rows["sql"][1, 0, 32] = 1
            rows["markup"][1, 0, 4] = 1
            rows["markup"][1, 1, 0] = 1
            rows["markup"][1, 1, 35] = 0.75
            rows["sql"][1, 0, 31] = 1
            rows["sql"][1, 0, 43] = 0.5
            rows["sql"][1, 2, 43] = 0.75
            rows["sql"][1, 3, 43] = 1
            f.write_bytes(head + frame + rows.tobytes())
            x, ids = J.field.read_fields(
                f, desc, parents, np.array([0, -1]), joint=True
            )
            self.assertEqual(ids.tolist(), [0])
            self.assertEqual(x.shape, (1, 336))
            self.assertEqual(
                np.flatnonzero(x[0]).tolist(),
                [88, 128, 158, 159, 191, 223, 255, 263, 295, 327, 335],
            )
            self.assertEqual(
                x[0, x[0] != 0].tolist(),
                [0.25, 0.5, 1, 0.5, 0.625, 0.75, 1, 0.5, 0.75, 1, 1],
            )
            with self.assertRaises(ValueError):
                J.field.read_fields(f, desc, parents, np.array([0, -1]))
            with self.assertRaises(ValueError):
                J.field.read_fields(f, desc, parents, np.array([-1, 0]), joint=True)
            for flag in (4, 64):
                rows["flags"][1] = 33 | flag
                v, ok = J.features.fields(rows)
                self.assertEqual(len(v), 0)
                self.assertFalse(ok.any())
            rows["flags"][1] = 1
            with self.assertRaises(ValueError):
                J.features.fields(rows)
            rows["flags"][1] = 33
            rows["sql"][1, 0, 32] = 0
            with self.assertRaises(ValueError):
                J.features.fields(rows)

    def test_winner_and_alternates(self):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td, "document.bin")
            desc = f.with_suffix(".jsonl")
            desc.write_text(
                json.dumps(
                    {
                        "id": 0,
                        "sha256": digest(0),
                        "role": "fit",
                        "fold": 2,
                        "y": 0,
                        "stratum": "x",
                        "group": "component",
                    }
                ),
                encoding="utf-8",
            )
            prefix = struct.pack(
                "<8s8I32s",
                b"SVSP0028",
                0,
                123,
                0,
                2,
                2,
                0,
                1,
                0,
                bytes.fromhex(digest(0)),
            )
            row = np.zeros(1280, dtype="<f4")
            row[6] = 0.25
            row[128] = 1
            row[448 + 92] = 1
            row[448 + 16] = 0.5
            row[640] = 1
            row[640 + 4] = 0.75
            row[928 + 32] = 1
            row[928 + 43] = 1
            row[928 + 88 + 31] = 0.5
            row[544:640] = 2
            row[784:928] = 3
            row[1104:] = 4
            f.write_bytes(prefix + row.tobytes())
            x, *_ = J.base.read_rows(f, desc, joint=True)
            self.assertEqual(x.shape, (1, 336))
            self.assertEqual(
                np.flatnonzero(x[0]).tolist(),
                [6, 88, 128, 175, 191, 192, 263, 264, 327, 335],
            )
            self.assertEqual(x.max(), 1)
            row[928 + 88 + 31] = np.nan
            f.write_bytes(prefix + row.tobytes())
            with self.assertRaises(ValueError):
                J.base.read_rows(f, desc, joint=True)

    def test_parent_weights_and_reproduction(self):
        n = 160
        fold = np.arange(n) // 40
        fold[fold == 3] = -1
        y = (np.arange(n) % 2) * (fold >= 0)
        strata = np.full(n, "s")
        owners = np.repeat(np.arange(100), 1 + np.arange(100) % 4)
        parent = np.r_[np.arange(120), owners]
        original = np.arange(len(parent)) < 120
        wt = J.parent_weights(parent, original, y, strata)
        target = J.base.balance(y[:120], strata[:120])
        np.testing.assert_allclose(np.bincount(parent, weights=wt), target)
        np.testing.assert_allclose(wt[:100], 0.5 * target[:100])
        with self.assertRaises(ValueError):
            J.parent_weights(parent, ~original, y, strata)
        for col in (255, 335):
            x = np.zeros((n, 336), "f4")
            x[:, col] = y
            documents = (x, y, fold, strata, None)
            values = x[owners].copy()
            for bad in (owners - 1, np.full_like(owners, 120), np.full_like(owners, n)):
                with self.assertRaises(ValueError):
                    J.design(documents, (values, bad))
            for seeds in ([], [3, 4], [3, 3, 7]):
                with self.assertRaises(ValueError):
                    J.train(documents, (values, owners), seeds, False)
            with J.threadpool_limits(limits=1):
                blob, stats = J.train(documents, (values, owners), [86], False)
                x[fold < 0, col] = 1
                repro, altered = J.train(documents, (values, owners), [86], False)
            self.assertEqual(blob, repro)
            self.assertEqual(stats[0]["positive_parents_supported"], 60)
            self.assertEqual(stats[0]["benign_references_supported"], 0)
            self.assertEqual(altered[0]["benign_references_supported"], 40)
            self.assertEqual(struct.unpack_from("<8sI", blob), (b"SVJRNK01", 1))
            part = blob[16:-32]
            self.assertEqual(struct.unpack_from("<I", blob, 12)[0], len(part))
            for b in (part, blob):
                self.assertEqual(hashlib.sha256(b[:-32]).digest(), b[-32:])
            self.assertEqual(struct.unpack_from("<8sH", part), (b"SVJROL01", 336))
            self.assertEqual(
                struct.unpack_from("<ddd", part, 20), (stats[0]["support_cut"],) * 3
            )
            self.assertEqual(struct.unpack_from("<HBB", part, 45), (col, 1, 2))
            self.assertEqual(struct.unpack_from("<HBB", part, 57), (65535, 0, 0))


if __name__ == "__main__":
    unittest.main()
