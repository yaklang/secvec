import unittest

import numpy as np
from relations import horizontal, locate, numeric, project, retained, summarize


def rows(n, width=136):
    a = np.zeros(
        n,
        dtype=[
            ("seq", "u4"),
            ("id", "u4"),
            ("field", "i4"),
            ("size", "u4"),
            ("location", "u1"),
            ("container", "u1"),
            ("flags", "u4"),
            ("x", "f4", width),
        ],
    )
    a["field"] = np.arange(n)
    return a


class RelationsTest(unittest.TestCase):
    def test_numeric(self):
        x = np.random.default_rng(0).random((13, 32))
        x[0] = 0
        z = numeric(x)
        i, j = np.triu_indices(32, 1)
        np.testing.assert_allclose(z["gmd"], np.abs(x[:, i] - x[:, j]).mean(1))
        self.assertEqual(z["gmd"][0], 0)
        self.assertTrue(np.isnan(z["effective"][0]))
        self.assertTrue(np.isnan(z["cv"][0]))
        with self.assertRaises(ValueError):
            numeric([[1, -1]])

    def test_distance_support(self):
        x = np.zeros((8, 32))
        x[1:4, 0] = [0.05, 0.25, 0.5]
        x[4:6, :2] = 0.25
        x[6] = 0.25
        x[7, :3] = [0.25, 0.25, 0.05]
        q = summarize({"mode": "payload", "input_sha256": "x"}, rows(8), numeric(x))
        self.assertEqual(q["active_rows"], 6)
        a, b, c, d = q["active_gmd_by_support"]
        self.assertEqual([u["nonzero"] for u in (a, b, c, d)], [1, 2, 3, 32])
        self.assertEqual(a["rows"], 2)
        self.assertAlmostEqual(a["mean_gmd_over_twice_mean"], 1)
        self.assertAlmostEqual(a["pearson"], 1)
        self.assertAlmostEqual(b["mean_gmd_over_twice_mean"], 30 / 31)
        self.assertIsNone(b["pearson"])
        self.assertAlmostEqual(d["mean_gmd_over_twice_mean"], 0)
        self.assertIsNone(d["pearson"])

    def test_leave_one_out(self):
        f = rows(6)
        f["seq"][-1] = 0xFFFFFFFF
        f["flags"][3] = 8
        f["location"][1] = 2
        f["x"][:, 0:2] = [[1, 0], [0, 1], [1, 0], [0, 1], [0, 0], [0, 1]]
        f["x"][1, 94] = 2 / 9
        # Selected prefix can be in another view. Use the source lane
        # and exclude the current observation by key, even with ties.
        k = f[[5, 1, 2, 3]].copy()
        k["x"][:, :88] = 0
        r, z = horizontal(f, k)
        np.testing.assert_array_equal(r["field"], [5, 1, 2])
        np.testing.assert_array_equal(z["global_peers"], [0, 3, 3])
        np.testing.assert_allclose(
            z["global_exclusive"], [np.nan, 1, 1 - 1 / np.sqrt(2)]
        )
        self.assertGreater(z["global_self_bias"][1], 0)
        self.assertEqual(z["part_exclusive"][2], 0)
        self.assertTrue(np.isnan(z["role_exclusive"]).all())
        self.assertTrue(np.isnan(z["primitive_exclusive"]).all())

    def test_retained_moments(self):
        x = np.random.default_rng(13).random((11, 12))
        x[7] = x[0]
        x[9] = 0
        s = np.array([0] * 10 + [1])
        v = retained(x, s)
        u = x[:9] / np.linalg.norm(x[:9], axis=1)[:, None]
        distances = 1 - u @ u.T
        np.fill_diagonal(distances, 0)
        means = distances.sum(1) / 8
        np.testing.assert_allclose(v["distance"][:9], means)
        self.assertTrue(np.isnan(v["distance"][9:]).all())
        for name, fn in [("mean", np.mean), ("maximum", np.max), ("variance", np.var)]:
            np.testing.assert_allclose(v[name][:10], fn(means))
            self.assertTrue(np.isnan(v[name][-1]))

    def test_sparse_views(self):
        f = rows(4)
        f["size"] = [6, 7, 8, 9]
        c = f[[1, 2]]
        c["x"][:, [0, 2]] = 0.5
        d = c[1:].copy()
        d["size"] = 1
        p = f[[0, 1, 3]]
        p["x"][:, 0] = [0, 1, 2]
        f, z = project(
            "payload", {"payload": f, "content": c, "normalized": d, "position": p}
        )
        np.testing.assert_allclose(z["view_cosine"], [np.nan, np.nan, 0, np.nan])
        np.testing.assert_allclose(z["position_distance"], [np.nan, np.nan, np.nan, 0])
        self.assertTrue(np.isnan(z["position_gap_variance"]).all())
        q = summarize({"mode": "payload", "input_sha256": "x"}, f, z)
        self.assertEqual(q["columns"]["position_ends"]["observed"], 3)
        self.assertIsNone(q["columns"]["position_gap_variance"]["mean"])
        self.assertIsNone(q["active_gmd_mean_pearson"])

    def test_reject_misjoins(self):
        f = rows(2)
        for a, b in [(f, f[:1]), (f, f[[0, 0]]), (f[[0, 0]], f)]:
            with self.assertRaises(ValueError):
                locate(a, b)
        for col in ("seq", "id", "location", "container", "size"):
            m = f.copy()
            m[col][0] = 1
            with self.assertRaises(ValueError):
                locate(m, f)
        r, z = horizontal(f, f[:0])
        self.assertEqual(len(r), 0)
        self.assertEqual(len(z["top_mean"]), 0)
