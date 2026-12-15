"""Schema and training checks for an offline optional role ensemble."""

import hashlib
import importlib.util
import json
import struct
import tempfile
import unittest
from pathlib import Path

HAS_ML = all(
    importlib.util.find_spec(n)
    for n in ("numpy", "sklearn", "threadpoolctl", "lightgbm", "scipy")
)
if HAS_ML:
    import numpy as np

    import train_role_rank as trainer


@unittest.skipUnless(HAS_ML, "requires the offline training environment")
class RoleTraining(unittest.TestCase):
    def test_explicit_format_and_winner(self):
        with tempfile.TemporaryDirectory() as tmp:
            x = Path(tmp, "input.bin")
            y = x.with_suffix(".jsonl")
            d = hashlib.sha256(b"text").digest()
            y.write_text(
                json.dumps(
                    {
                        "id": 2,
                        "sha256": d.hex(),
                        "role": "fit",
                        "fold": 0,
                        "y": 1,
                        "stratum": "one",
                        "group": "g",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            header = struct.pack("<8s8I32s", b"SVSP0028", 2, 4, 1, 2, 2, 0, 1, 0, d)
            # All peak and non-input coordinates differ from the winner.
            row = np.ones(128 + 256 + 64 + 192 + 288 + 352, "<f4")
            row[:88] = 0
            row[448 : 448 + 96] = 0
            row[448 + 92] = 1
            row[640 + 4 : 640 + 36] = 0.25
            row[928 : 928 + 32] = 0.75
            x.write_bytes(header + row.tobytes())
            a, _, _, _ = trainer.base.read_rows(x, y, roles=True)
            self.assertEqual(a.shape, (1, 248))
            self.assertEqual(np.flatnonzero(a[0, :184]).tolist(), [180])
            np.testing.assert_array_equal(a[0, 184:216], 0.25)
            np.testing.assert_array_equal(a[0, 216:], 0.75)
            with self.assertRaises(ValueError):
                trainer.base.read_rows(x, y)
            for i in [448 + 92, 640, 928 + 32, 640 + 5, 928 + 31]:
                bad = row.copy()
                bad[i] = 0 if i in (448 + 92, 640, 928 + 32) else np.inf
                x.write_bytes(header + bad.tobytes())
                with self.assertRaises(ValueError):
                    trainer.base.read_rows(x, y, roles=True)

    def test_rank_ensemble(self):
        n = 160
        x = np.zeros((n, 248), "f4")
        fold = np.arange(n) // 40
        fold[fold == 3] = -1
        y = (np.arange(n) % 2) * (fold >= 0)
        x[:, 247] = y
        data = x, y, fold, np.array(["a"] * n)
        for seeds in [[], [3, 3, 3], [1, 2], list(range(7))]:
            with self.assertRaises(ValueError):
                trainer.train(data, "both", seeds, False)
        self.assertEqual(
            [len(x) for x in trainer.PRESETS.values()], [128, 160, 160, 192]
        )
        for large in (False, True):
            with trainer.threadpool_limits(limits=1):
                blob, stats = trainer.train(data, "both", [3, 5, 7], large)
                same, _ = trainer.train(data, "both", [3, 5, 7], large)
                control, _ = trainer.train(data, "control", [3], large)
            self.assertEqual(blob, same)
            self.assertEqual(hashlib.sha256(blob[:-32]).digest(), blob[-32:])
            self.assertEqual(struct.unpack_from("<8sI", blob), (b"SVPRNK02", 3))
            self.assertEqual(control[16 + 45], 255)
            start = 12
            for report in stats:
                size = struct.unpack_from("<I", blob, start)[0]
                f = blob[start + 4 : start + 4 + size]
                start += size + 4
                self.assertEqual(hashlib.sha256(f[:-32]).digest(), f[-32:])
                self.assertEqual(
                    struct.unpack_from("<8sHH", f), (b"SVPROL01", 248, report["trees"])
                )
                self.assertEqual(f[45], 247)
                self.assertEqual(struct.unpack_from("<ddd", f, 20), report["cuts"])
                self.assertEqual(report["calibration_hits"][-1], 0)
                self.assertEqual(report["oof_positive_hits"][0], 60)
            self.assertEqual(start, len(blob) - 32)


if __name__ == "__main__":
    unittest.main()
