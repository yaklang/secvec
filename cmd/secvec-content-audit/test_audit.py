import tempfile
import unittest
from pathlib import Path

import numpy as np
from audit import MODELS, forest, leaves, matrix, metrics, sensitivity


class AuditTests(unittest.TestCase):
    assets = Path(__file__).resolve().parents[2] / "assets"

    def test_reference(self):
        for stage in MODELS:
            trees, _, _, receipt = forest(self.assets, stage)
            self.assertEqual(len(trees), receipt["trees"])
        f = forest(self.assets, "review")[3]
        self.assertEqual(
            [f["tree_uses"][d] for d in (6, 9, 10, 12, 76, 77, 78, 79, 80, 81)],
            [0, 28, 10, 27, 0, 0, 0, 0, 0, 0],
        )
        x = np.zeros((3, 192), np.float32)
        obs = sensitivity("review", x, None, np.random.default_rng(2), 1, self.assets)
        self.assertNotIn("baseline", obs)
        self.assertEqual(
            obs["groups"]["entropy"]["permute"], [{"flips": 0, "mean_abs_delta": 0}]
        )

    def test_double_threshold(self):
        nodes = [(0, 1, 2, 1.0 - 1e-10), (255, 0, 0, -2.0), (255, 0, 0, 3.0)]
        scores = leaves(nodes, np.array([[0.0], [1.0], [1.0]], dtype=np.float32))
        np.testing.assert_array_equal(scores, [-2.0, 3.0, 3.0])
        self.assertEqual(metrics(scores, 0, np.array([0, 1, 0]))["auc"], 0.75)

    def test_reject_bad_checksum(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)
            (path / "x.bin").write_bytes(bytes(24))
            with self.assertRaisesRegex(ValueError, "checksum"):
                matrix(path, "x", {"width": 0, "rows": 1, "sha256": ""})
