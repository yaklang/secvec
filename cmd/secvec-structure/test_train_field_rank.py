"""Small synthetic checks for the private HTTP training command."""

import hashlib
import importlib.util
import json
import struct
import tempfile
import unittest
from pathlib import Path

HAS_ML = all(
    importlib.util.find_spec(name)
    for name in ("numpy", "scipy", "sklearn", "threadpoolctl", "lightgbm")
)
if HAS_ML:
    import numpy as np

    import train_field_rank as F


def digest(i):
    return hashlib.sha256(str(i).encode()).hexdigest()


@unittest.skipUnless(HAS_ML, "requires the offline training environment")
class FieldTraining(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name, "fields.bin")
        self.manifest = self.path.with_suffix(".jsonl")
        self.parents = [digest(i) for i in range(3)]
        self.folds = np.array([0, 1, -1])

    def sample(self, change=None, *, written=2, flags=33, component=1, value=0.25):
        b = bytearray(struct.pack("<8s4I", b"SVSK0001", 2, 19, 4160, 2500))
        rows = []
        for i in range(2):
            u = bytearray(4184 + 2 * 2500)
            struct.pack_into("<4I", u, 0, i, 1, i + 1, 6)
            u[32:64] = bytes.fromhex(digest(i + 30))
            struct.pack_into("<2I", u, 4160, 2, written)
            # Two valid values. The target is not the winner.
            for p, j in enumerate([4, 2]):
                off = 4184 + p * 2500
                struct.pack_into("<3I", u, off, j, 0, flags)
                u[off + 26] = component
                struct.pack_into("<f", u, off + 32, 1 if p == 0 else value)
                struct.pack_into("<f", u, off + 32 + 88 * 4, 123)
                for at in (15, 16, 31, 32, 47, 48, 63, 64, 79, 80, 87, 88):
                    struct.pack_into("<f", u, off + 1728 + 4 * at, at)
            b.extend(u)
            row = {
                "id": i,
                "role": "fit",
                "sha256": digest(30 + i),
                "field": 2,
                "parent": self.parents[i],
                "views": [self.parents[i], digest(10 + i)],
            }
            if change and i == 1:
                row.update(change)
            rows.append(json.dumps(row))
        self.manifest.write_text("\n".join(rows), encoding="utf-8")
        self.path.write_bytes(b)

    def read(self):
        return F.read_fields(self.path, self.manifest, self.parents, self.folds)

    def test_annotation_and_schema(self):
        self.sample()
        x, p = self.read()
        self.assertEqual(p.tolist(), [0, 1])
        self.assertEqual(x.shape, (2, 128))
        np.testing.assert_array_equal(x[0], x[1])
        self.assertEqual(
            np.flatnonzero(x[0]).tolist(), [0, 88, 103, 104, 119, 120, 127]
        )
        self.assertEqual(x[0, x[0] != 0].tolist(), [0.25, 16, 31, 48, 63, 80, 87])
        blob = self.path.read_bytes()
        for b in [
            blob[:23],
            blob[:-1],
            blob + blob[24:],
            b"SVSK0002" + blob[8:],
            blob[:12] + bytes(4) + blob[16:],
        ]:
            with self.subTest(size=len(b)), self.assertRaises(ValueError):
                self.path.write_bytes(b)
                self.read()

    def test_forbidden_roles_and_views(self):
        for change in [
            {"id": 0},
            {"id": True},
            {"role": "diagnostics"},
            {"sha256": digest(30)},
            {"field": 1},
            {"field": True},
            {"parent": digest(2), "views": [digest(2)]},
            {"parent": digest(20), "views": [digest(20)]},
            {"views": []},
            {"views": [digest(1), digest(0)]},
            {"views": [digest(1), digest(10)]},
            {"views": [digest(1), digest(2)]},
            {"views": [digest(1), "bad"]},
        ]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.sample(change)
                self.read()
        for kw in [
            {"written": 1},
            {"flags": 0},
            {"flags": 3},
            {"flags": 129},
            {"component": 2},
            {"value": np.nan},
        ]:
            with self.subTest(kw=kw), self.assertRaises(ValueError):
                self.sample(**kw)
                self.read()

    def test_nested_splits_and_reproducibility(self):
        n = 120
        fold = np.arange(n) // 30
        fold[fold == 3] = -1
        y = (np.arange(n) % 2) * (fold >= 0)
        x = np.zeros((n, 184), "f4")
        x[:, :3] = y[:, None]
        st = np.full(n, "s")
        parents = np.repeat(np.arange(90), 1 + np.arange(90) % 3)
        field = x[parents, :128].copy()
        w = F.parent_weights(parents, y, st)
        np.testing.assert_allclose(
            np.bincount(parents, weights=w), F.H.balance(y[:90], st[:90])
        )
        data = (x, y, fold, st, None)
        with F.threadpool_limits(limits=1):
            a = F.teacher_targets(x, y, fold, st, 81)
            altered = x.copy()
            altered[(fold == 1) | (fold < 0)] = 0.123
            b = F.teacher_targets(altered, y, fold, st, 81)
            np.testing.assert_array_equal(a[1], b[1])
            for key, v in a.items():
                np.testing.assert_array_equal(
                    np.isfinite(v), (fold >= 0) & (fold != key)
                )
            for seeds in [[], [81, 81, 7], [7, 8]]:
                with self.assertRaises(ValueError):
                    F.train(data, (field, parents), seeds, True)
            with self.assertRaises(ValueError):
                F.train(data, (field, np.full_like(parents, 99)), [1], False)
            for hard in (False, True):
                blob, stats = F.train(data, (field, parents), [81], hard)
                self.assertEqual(
                    F.train(data, (field, parents), [81], hard), (blob, stats)
                )
                self.assertEqual(struct.unpack_from("<8sI", blob), (b"SVFRNK01", 1))
                at = 12
                for magic, width in [(b"SVFWIR01", 128), (b"SVFLEX01", 88)]:
                    size = struct.unpack_from("<I", blob, at)[0]
                    at += 4
                    part = blob[at : at + size]
                    self.assertEqual(struct.unpack_from("<8sH", part), (magic, width))
                    self.assertEqual(part[-32:], hashlib.sha256(part[:-32]).digest())
                    at += size
                self.assertEqual(blob[at:], hashlib.sha256(blob[:at]).digest())


if __name__ == "__main__":
    unittest.main()
