import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from training_cohorts import main, plan


def original(i, *, family=None, group=None, source="one", fold=0):
    digest = hashlib.sha256(str(i).encode()).hexdigest()
    return {
        "sample_id": str(i),
        "parent": digest,
        "sha256": digest,
        "partition": "training",
        "label": "attack" if family else "benign",
        "family": family,
        "supervision": "reviewed",
        "training_eligible": True,
        "source_group": source,
        "template_group": group or digest,
        "group": group or digest,
        "fold": fold,
    }


class TestPlan(unittest.TestCase):
    def setUp(self):
        self.rows = [
            original(1, family="A", group="a"),
            original(2, family="A", group="a"),
            original(3, family="A"),
            original(4, family="A", source="two", fold=1),
            original(5, family="B", fold=1),
            original(6),
            original(7, fold=1),
        ]
        self.view = {
            **self.rows[0],
            "sample_id": "eight",
            "sha256": "a" * 64,
            "verified_equal": True,
        }

    def test_views_do_not_inflate_parent_or_class(self):
        for level in ("parent", "family", "source", "template"):
            w, info = plan(self.rows, level)
            v, extra = plan([self.view, *self.rows], level)
            self.assertEqual(info["parents"], extra["parents"])
            self.assertAlmostEqual(sum(w[:5]), 1.4)
            self.assertAlmostEqual(sum(w[5:]), 5.6)
            self.assertAlmostEqual(v[0] + v[1], w[0])
            self.assertEqual(v[2:], w[1:])

    def test_hierarchical_weighting(self):
        unbalanced, _ = plan(self.rows, "parent")
        self.assertEqual(len(set(unbalanced[:5])), 1)
        uniform, _ = plan(self.rows, "template", power=0)
        self.assertAlmostEqual(uniform[0] + uniform[1], uniform[2])
        self.assertAlmostEqual(sum(uniform[:3]), uniform[3])
        self.assertAlmostEqual(sum(uniform[:4]), uniform[4])
        baseline, _ = plan(self.rows, "template", power=1)
        for a, b in zip(unbalanced, baseline, strict=True):
            self.assertAlmostEqual(a, b)

    def test_isolation_and_consent(self):
        for patch in (
            {"fold": False},
            {"fold": -1},
            {"fold": 1},
            {"label": "unknown"},
            {"partition": "development"},
            {"partition": "calibration"},
            {"partition": "validation"},
            {"supervision": "candidate"},
            {"training_eligible": 1},
            {"training_eligible": False},
            {"sample_id": "2"},
            {"family": ""},
            {"template_group": ""},
            {"sha256": self.rows[-1]["sha256"]},
            {"group": "different"},
            {"parent": "invalid"},
        ):
            with self.subTest(change=patch), self.assertRaises(ValueError):
                plan([{**self.rows[0], **patch}, *self.rows[1:]])
        for field in (
            "verified_equal",
            "training_eligible",
            "source_group",
            "parent",
            "group",
        ):
            with self.subTest(field=field), self.assertRaises(ValueError):
                plan([*self.rows, {k: v for k, v in self.view.items() if k != field}])
        for patch in ({"source_group": "other"}, {"family": "B"}, {"parent": "0" * 64}):
            with self.assertRaises(ValueError):
                plan([*self.rows, {**self.view, **patch}])

    def test_exploration_never_authorizes_training(self):
        pending = {
            **original(8, family="C"),
            "supervision": "candidate",
            "training_eligible": False,
        }
        with self.assertRaises(ValueError):
            plan([*self.rows, pending])
        _, info = plan([*self.rows, pending], explore=True)
        self.assertEqual(info["candidate_parents"], 1)
        self.assertTrue(info["experiment_only"])
        pending["training_eligible"] = True
        with self.assertRaises(ValueError):
            plan([*self.rows, pending], explore=True)

    def test_same_bytes_with_new_view_id_are_not_extra_votes(self):
        for owner in self.rows[:2]:
            dup = {
                **owner,
                "sample_id": "again",
                "sha256": self.view["sha256"],
                "verified_equal": True,
            }
            with self.assertRaisesRegex(ValueError, "duplicate observation"):
                plan([*self.rows, self.view, dup])

    def test_file_is_bound_and_never_overwritten(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "in"
            out = Path(folder) / "out"
            path.write_text(
                "".join(json.dumps(r) + "\n" for r in self.rows), encoding="utf-8"
            )
            main([str(path), str(out)])
            data = [
                json.loads(line)
                for line in out.read_text(encoding="utf-8").splitlines()
            ]
            self.assertEqual(
                data[0]["input_sha256"], hashlib.sha256(path.read_bytes()).hexdigest()
            )
            self.assertEqual(len(data), len(self.rows) + 1)
            with self.assertRaises(FileExistsError):
                main([str(path), str(out)])
