import unittest

import numpy as np
from fit import COMPACT, NORMALIZED, features, normalized_features


class NormalizedFeatures(unittest.TestCase):
    def test_shared_inputs(self):
        raw = np.zeros((4, 96), dtype="f")
        # Two ASCII letters and one three-byte scalar.
        raw[0, [1, 2, 4, 81]] = [1, 2 / 3, 1 / 3, 3 / 5]
        raw[1, [1, 4, 81]] = [1, 1, 1]
        # Invalid UTF-8 uses byte counts even in the original view.
        raw[2, [2, 81]] = [0.75, 0.25]
        raw[3, [1, 8, 9, 40, 44, 57, 80]] = [1, 0.4, 0.2, 0.15, 0.1, 1, 0.2]
        copy = raw.copy()
        view = normalized_features(raw)
        self.assertEqual(view.shape, (4, 40))
        np.testing.assert_allclose(view[:, 2], [0.4, 0, 0.75, 0])
        np.testing.assert_allclose(view[3, 4:6], [0.4, 0.2])
        self.assertEqual(view[3, 15], 1)
        self.assertEqual(view[3, 26:38].sum(), 3)
        self.assertEqual(view[3, 37], 1)
        self.assertTrue(np.isfinite(view).all())
        self.assertEqual(len(set(NORMALIZED)), len(NORMALIZED))
        np.testing.assert_array_equal(raw, copy)
        data = None, raw, None, None
        np.testing.assert_array_equal(features(data, "compact")[0], raw[:, COMPACT])
        expanded, _, _ = features(data, "normalized-bx")
        np.testing.assert_array_equal(expanded[:, :40], view)
        np.testing.assert_array_equal(expanded[:, 80:], view != 0)


if __name__ == "__main__":
    unittest.main()
