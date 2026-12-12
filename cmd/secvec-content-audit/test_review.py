import unittest

import numpy as np
from review import ROW, VARIANTS, isolate, join, metrics, peers, reduce, thresholds


class ReviewTests(unittest.TestCase):
    @staticmethod
    def samples(groups, y, perms):
        a = np.zeros(len(y), dtype=ROW)
        a["group"] = groups
        a["y"] = y
        a["perm"] = perms
        a["old"] = 1
        return a

    def test_whole_request_permissions(self):
        a = self.samples(
            [0, 0, 1, 1, 2, 2, 3], [0, 0, 0, 0, 1, 1, 1], [1, 0, 1, 1, 2, 1, 1]
        )
        s = np.array([-4, -5, -4, -6, 10, -4, -1])
        y, lo, hi, _old, _score = reduce(a, s)
        np.testing.assert_array_equal(y, [0, 0, 1, 1])
        np.testing.assert_array_equal(lo, [np.inf, -4, np.inf, -1])
        np.testing.assert_array_equal(hi, [-np.inf, -np.inf, 10, -np.inf])
        c = thresholds(a, s)
        self.assertIsNone(c["high"])
        m = metrics(a, s, c)
        self.assertEqual(m["transition"][0][1], [1, 1, 0])
        self.assertEqual(m["transition"][1][1], [0, 2, 0])
        self.assertIsNone(thresholds(a[:-1], s[:-1])["low"])
        self.assertEqual(metrics(a[:0], s[:0], c)["pass_eligible"], [0, 0])

    def test_no_repeated_value_or_multi_cue_fit(self):
        tr = self.samples([0, 0, 1, 2, 3], [0, 0, 1, 1, 0], 0)
        ca = self.samples([4, 5, 6, 6], [0, 1, 0, 0], 0)
        va = self.samples([7, 8], [0, 1], 0)
        tr["x"][:, 0] = [1, 2, 3, 4, 5]
        ca["x"][:, 0] = [3, 6, 7, 8]
        va["x"][:, 0] = [7, 9]
        p, q, _ = isolate([tr, ca, va])
        np.testing.assert_array_equal(p["group"], [2, 3])
        np.testing.assert_array_equal(q["group"], [4, 5])

    def test_selected_peer_excludes_names_and_other_requests(self):
        dtype = [("seq", "u4"), ("field", "i4"), ("flags", "u4"), ("x", "f4", 120)]
        z = np.zeros(5, dtype=dtype)
        z["seq"] = [0, 0, 0, 1, 2]
        z["field"] = [2, 0, 1, 0, 2]
        z["flags"][2] = 8
        z["x"][:, 6] = [0.25, 0.5, 1, 0.75, 1]
        x = peers(z[[1, 3]], z)
        self.assertEqual(x.shape, (2, 32))
        self.assertEqual(x[0, 0], 0.25)
        self.assertEqual(x[0, 16], 0.25)
        self.assertFalse(x[1].any())
        with self.assertRaises(ValueError):
            join(z, z[:-1])
        with self.assertRaises(ValueError):
            join(z, np.r_[z, z])
        for name, cols in VARIANTS.items():
            self.assertEqual(len(cols), len(set(cols)))
            if name.isdigit():
                self.assertEqual(int(name), len(cols))


if __name__ == "__main__":
    unittest.main()
