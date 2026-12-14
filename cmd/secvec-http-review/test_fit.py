"""Regression tests for request-level isolation and two-sided calibration."""

import unittest

import fit
from fit import np


class ReviewTrainingTest(unittest.TestCase):
    def test_purge_whole_requests_and_ambiguous_positive_labels(self):
        rows = np.zeros(13, dtype=fit.ROW)
        rows["request"] = [1, 2, 3, 3, 4, 4, 5, 6, 7, 7, 8, 9, 9]
        rows["split"] = [0] * 6 + [1] * 4 + [2] * 3
        rows["label"] = [0, 1, 0, 0, 1, 1, 0, 1, 0, 0, 0, 1, 1]
        rows["x"][:, 0] = np.arange(len(rows))
        # Same value under a different role in the validation request.
        rows["x"][2, 0] = rows["x"][8, 0] = rows["x"][10, 0]
        rows["x"][2, 168] = 0.5
        train, calibration, validation = fit.partitions(rows)
        self.assertEqual(train["request"].tolist(), [1, 2])
        self.assertEqual(calibration["request"].tolist(), [5, 6])
        self.assertEqual(validation["request"].tolist(), [8, 9, 9])
        rows["label"][-1] = 0
        with self.assertRaisesRegex(ValueError, "inconsistent"):
            fit.partitions(rows)

    def test_request_permissions_and_cut_boundaries(self):
        rows = np.zeros(8, dtype=fit.ROW)
        rows["request"] = [1, 1, 2, 2, 3, 3, 4, 5]
        rows["label"] = [0, 0, 1, 1, 0, 0, 1, 0]
        rows["permissions"] = [1, 0, 1, 1, 2, 0, 2, 1]
        margins = np.array([-9, -8, -8, -3, 5, 10, 5.4, -3.5])
        scores = fit.reduce_scores(rows, margins)
        cuts = fit.cuts(scores)
        self.assertEqual(cuts, (-3.5, 0, 5.4))
        counts = fit.counts(scores, cuts)
        self.assertEqual(counts["pass"], [0, 0])
        self.assertEqual(counts["alert"], [0, 1])
        self.assertEqual(counts["review"], [3, 1])
        rows["permissions"][4] = 0
        with self.assertRaisesRegex(ValueError, "calibration"):
            fit.cuts(fit.reduce_scores(rows, margins))


if __name__ == "__main__":
    unittest.main()
