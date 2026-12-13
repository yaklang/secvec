"""Check training provenance without relying on host profiler availability."""

import json
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
from unittest.mock import patch

from train_pgo import train, verify


class Training(unittest.TestCase):
    def test_training_reports(self):
        first = {
            "run": 1,
            "input_sha256": "a",
            "settings": {"profiling": True},
            "requests": 2,
            "input_bytes": 57,
            "incomplete": 1,
            "by_label": {"benign": {"review": 1}},
        }
        second = dict(first, run=2)

        def check(row):
            reports = "\n".join(map(json.dumps, [first, row]))
            return verify(reports, "a", 2)

        self.assertEqual(check(second)["incomplete"], 1)
        for edit in (
            {"run": 1},
            {"input_sha256": "b"},
            {"settings": {}},
            {"requests": 3},
            {"by_label": {}},
            {"incomplete": 0},
        ):
            with self.assertRaises(ValueError):
                check(second | edit)
        with self.assertRaises(ValueError):
            verify(json.dumps(first), "a", 2)

    @patch("train_pgo.run")
    def test_decline_unexpected_input_before_build(self, run):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name)
            pack = path / "train.bin"
            pack.write_bytes(b"changed training pack")
            args = Namespace(training=pack, output=path / "out", sha256="a" * 64)
            with self.assertRaisesRegex(ValueError, "digest"):
                train(args)
            self.assertFalse(args.output.exists())
            run.assert_not_called()

