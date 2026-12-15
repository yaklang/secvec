import itertools
import json
import math
import unittest

from bench_metrics import ScoreRanking


class RankingTests(unittest.TestCase):
    def grade(self, rows):
        ranking = ScoreRanking("test")
        for row in rows:
            ranking.add(*row)
        result = ranking.report()
        self.assertEqual(json.loads(json.dumps(result, allow_nan=False)), result)
        return result

    def test_ties_and_missing(self):
        cases = [(1, 0.9), (1, 0.5), (0, 0.5), (0, 0.1)]
        r = self.grade(cases + [(0, None)])
        self.assertEqual(r["roc_auc"], 0.875)
        self.assertAlmostEqual(r["pr_auc_average_precision"], (1 + 2 / 3) / 2)
        self.assertAlmostEqual(r["brier"], 0.13)
        self.assertAlmostEqual(r["ece10"], 0.05)
        self.assertEqual(r["missing"], {"attack": 0, "benign": 1})
        self.assertEqual(r["scored"], {"attack": 2, "benign": 2})
        self.assertEqual(r["largest_tie"], 2)
        self.assertAlmostEqual(r["effective_score_levels"], 16 / 6)
        for part in r["partial_roc_auc"]:
            x = part["max_fpr"]
            self.assertAlmostEqual(part["area"], x * (0.5 + x / 2))
        for p in r["empirical_recall_at_fpr"]:
            self.assertEqual((p["threshold"], p["recall"]["rate"], p["max_fp"]), (0.9, 0.5, 0))
        for p in r["empirical_fpr_at_recall"]:
            self.assertEqual(p["threshold"], 0.5)
            self.assertEqual(p["fpr"]["rate"], 0.5)
        self.assertAlmostEqual(r["iid_zero_fp_upper95_if_fixed"], 1 - math.sqrt(0.05))
        for order in itertools.permutations(cases):
            self.assertEqual(r, self.grade([*order, (0, None)]))

    def test_quantile_and_boundary(self):
        r = self.grade([(1, 1.0)] * 9 + [(1, 0.7), (0, 0.8)] + [(0, 0.01)] * 99)
        self.assertEqual(r["fpr_resolution"], 0.01)
        self.assertEqual(r["percentiles"]["benign"]["99"], 0.01)
        self.assertEqual(r["percentiles"]["attack"]["10"], 0.7)
        self.assertEqual([v["recall"]["n"] for v in r["empirical_recall_at_fpr"]], [10, 9, 9, 9, 9])
        self.assertEqual([v["fpr"]["n"] for v in r["empirical_fpr_at_recall"]], [0, 1, 1])
        self.assertEqual(r["fixed_cuts"][0]["fpr"]["n"], 1)

    def test_no_discrimination(self):
        r = self.grade([(0, 0.0), (1, 0.0), (0, 0.0)])
        self.assertEqual(r["roc_auc"], 0.5)
        self.assertEqual(r["pr_auc_average_precision"], 1 / 3)
        self.assertEqual(r["endpoint_counts"], {"zero": 3, "one": 0})
        self.assertEqual(r["effective_score_levels"], 1)
        for part in r["partial_roc_auc"]:
            self.assertAlmostEqual(part["standardized"], 0.5)
        for row in r["empirical_recall_at_fpr"]:
            self.assertIsNone(row["threshold"])
            self.assertEqual(row["recall"]["n"], 0)
            self.assertIsNone(row["precision"]["rate"])

    def test_half_per_mille_and_partial_area(self):
        rows = [(1, 1.0), (0, 0.8), (1, 0.7)] + [(0, 0.1)] * 1999
        r = self.grade(rows)
        self.assertEqual(r["endpoint_counts"], {"zero": 0, "one": 1})
        point = r["empirical_recall_at_fpr"][2]
        self.assertEqual((point["target"], point["max_fp"]), (0.0005, 1))
        self.assertEqual(point["recall"]["n"], 2)
        self.assertAlmostEqual(r["partial_roc_auc"][2]["area"], 0.00025)
        r = self.grade(rows[:-1])
        point = r["empirical_recall_at_fpr"][2]
        self.assertEqual((point["max_fp"], point["recall"]["n"]), (0, 1))
        for part in self.grade([(1, 1), (0, 0)])["partial_roc_auc"]:
            self.assertAlmostEqual(part["standardized"], 1)

    def test_undefined_and_invalid(self):
        for rows in ([], [(1, None)], [(0, 0.1)], [(1, 0.2)]):
            r = self.grade(rows)
            self.assertIsNone(r["roc_auc"])
            self.assertIsNone(r["pr_auc_average_precision"])
            self.assertFalse(r["empirical_fpr_at_recall"])
            self.assertFalse(r["empirical_recall_at_fpr"])
            self.assertFalse(r["partial_roc_auc"])
        for y in (2, -1, 0.0, "unknown"):
            with self.assertRaises(ValueError):
                self.grade([(y, 0.5)])
        for score in (True, math.nan, math.inf, -1, 1.1, "0.5"):
            with self.assertRaises(ValueError):
                self.grade([(1, score)])
