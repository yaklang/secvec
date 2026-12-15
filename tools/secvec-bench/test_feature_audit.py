import unittest
from collections import Counter

from feature_audit import FeatureAudit, permutation


class TestFeatureAudit(unittest.TestCase):
    def test_pure_source_shortcut(self):
        y = [0, 0, 1, 1]
        audit = FeatureAudit(y, ["one", "one", "two", "two"])
        item = audit.column(y)
        self.assertEqual(item["label"], {"bits": 1.0, "mixed_label_rows": 4})
        self.assertEqual(
            item["label_given_source"], {"bits": 0.0, "mixed_label_rows": 0}
        )
        self.assertEqual(item["permuted_given_both_bits"], [0.0] * 5)
        self.assertEqual(item["active_sources"], 1)
        self.assertEqual(item["active_positive"], 2)

    def test_conditional_support(self):
        y = [0, 1, 0, 1, 1, 1]
        audit = FeatureAudit(
            y, ["mixed"] * 4 + ["pure"] * 2, baseline=[0, 0, 0, 1, 1, 1]
        )
        item = audit.column(y)
        self.assertAlmostEqual(item["label_given_source"]["bits"], 4 / 6)
        self.assertEqual(item["label_given_source"]["mixed_label_rows"], 4)
        self.assertEqual(item["label_given_both"]["mixed_label_rows"], 3)
        self.assertEqual(item["label_given_both"], item["label_given_score"])
        self.assertEqual(audit.column([0] * 6)["label"]["bits"], 0)
        self.assertEqual(audit.column([0] * 6)["active_sources"], 0)
        self.assertGreater(
            audit.column([0, 0, 0, 0, 1, 1])["source_given_label_bits"], 0
        )

    def test_interaction_and_redundancy(self):
        y, a, b = [0, 1, 1, 0], [0, 1, 0, 1], [0, 0, 1, 1]
        audit = FeatureAudit(y, [0] * 4)
        self.assertEqual(audit.interaction(a, b)["excess_bits"], 1.0)
        self.assertEqual(audit.interaction(y, y)["excess_bits"], -1.0)
        self.assertEqual(audit.interaction(y, y)["right_increment_bits"], 0.0)
        self.assertEqual(
            FeatureAudit(y, [0] * 4, baseline=y).interaction(a, b)["joint_bits"], 0.0
        )

    def test_sparse(self):
        col = [0] * 100 + [2, 3]
        audit = FeatureAudit([0] * 100 + [1, 1], [0] * 102)
        item = audit.column(col)
        self.assertEqual((item["bins"], item["active"]), (2, 2))
        self.assertGreater(item["label"]["bits"], 0)
        self.assertEqual(item, audit.column(col))

    def test_permutation_preserves_groups(self):
        groups = [0, 1, 0, 2, 1, 0, 3]
        idx = permutation(groups, 12)
        self.assertEqual(idx, permutation(groups, 12))
        self.assertEqual(Counter(idx), Counter(range(len(idx))))
        self.assertEqual([groups[i] for i in idx], groups)
        self.assertEqual((idx[3], idx[6]), (3, 6))

    def test_reject_bad_inputs(self):
        for invalid in ([], [1], [2, 0], [0, 1.0], [None, 1]):
            with self.assertRaises(ValueError):
                FeatureAudit(invalid, ["a", "b"])
        for kwargs in (
            {"seeds": []},
            {"seeds": [1, 1]},
            {"baseline": [-1, 2]},
            {"baseline": [0]},
        ):
            with self.assertRaises(ValueError):
                FeatureAudit([0, 1], ["x", "x"], **kwargs)
        audit = FeatureAudit([0, 1], ["x", "x"])
        for col in ([0, float("nan")], [float("inf"), 1], [0], [0, "1"]):
            with self.assertRaises(ValueError):
                audit.column(col)
        with self.assertRaises(ValueError):
            FeatureAudit([1, 0], ["x", None])
