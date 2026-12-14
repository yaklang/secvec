"""Offline replay contract tests. Only synthetic bytes enter the private corpus."""

import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import corpus
import feedback


class FeedbackTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.data = self.root / "cases"
        self.base = self.root / "release"
        self.next = self.root / "candidate"
        self.lock = self.root / "lock.json"
        self.out = self.root / "comparison.json"
        self.base.write_bytes(b"one")
        self.next.write_bytes(b"two")
        self.a, self.b = [], []
        self.runs = []
        source = corpus.Source(
            "sample", "local:test", "v1", "test", "0" * 64, "synthetic", "dev", "demo"
        )
        with corpus.Writer(self.data, "http", [source], version="1") as writer:
            for i, (label, old, new) in enumerate(
                (
                    ("attack", "alert", "review"),
                    ("benign", "alert", "review"),
                    ("benign", "pass", "alert"),
                    ("unknown", "pass", "incomplete"),
                    ("protocol_anomaly", "review", "review"),
                    ("business_anomaly", "pass", "pass"),
                    ("ambiguous", "review", "pass"),
                )
            ):
                raw = f"GET /test/{i} HTTP/1.1\r\nX-Note: do-not-copy\r\n\r\n".encode()
                obs = {"decision": old, "incomplete": False, "issues": 0}
                writer.add(
                    raw,
                    source="sample",
                    original=label,
                    label=label,
                    confidence="medium",
                    application="demo",
                    template="note",
                    parent=str(i),
                    basis="synthetic expectation",
                    metadata={"observed": obs},
                )
                for dest, action in ((self.a, old), (self.b, new)):
                    dest.append(
                        {
                            "id": i,
                            "y": int(label == "attack"),
                            "input_sha256": corpus.sha(raw),
                            "schema": "secvec.replay.v1",
                            "mode": "http",
                            "bytes": len(raw),
                            "payload_bytes": 10,
                            "fields": 2,
                            "omitted": 0,
                            "evidence": {"detail": "do-not-copy"},
                            "alert": action == "alert",
                            "review": action == "review",
                            "incomplete": action == "incomplete",
                            "issues": int(action == "incomplete"),
                            "review_reasons": int(action == "review"),
                            "protocol_anomaly": dest is self.a
                            and label == "protocol_anomaly",
                            "policy_violation": int(
                                dest is self.a and label == "business_anomaly"
                            ),
                        }
                    )
        self.b[3]["payload_bytes"] -= 1
        patch = mock.patch.object(feedback.subprocess, "run", self.replay)
        patch.start()
        self.addCleanup(patch.stop)

    def replay(self, cmd, *, stdin, stdout, stderr, check):
        self.assertFalse(check)
        self.assertEqual(stderr, feedback.subprocess.DEVNULL)
        self.runs.append(cmd)
        self.assertEqual(stdin.read(), self.data.with_suffix(".bin").read_bytes())
        for row in self.a if cmd[0].name == "release" else self.b:
            stdout.write(corpus.dump(row) + b"\n")
        return SimpleNamespace(returncode=0)

    def run_tool(self, op, *extra):
        args = [op, "--corpus", self.data, "--baseline", self.base]
        if op == "pin":
            args.extend(["--out", self.lock])
        else:
            args.extend(
                ["--lock", self.lock, "--candidate", self.next, "--out", self.out]
            )
        return feedback.main(list(map(str, [*args, *extra])))

    def test_diff(self):
        cfg = self.root / "settings"
        corpus.emit(cfg, {"standard-bytes": 128, "record-reserve": True})
        self.assertEqual(self.run_tool("pin", "--settings", cfg), 0)
        self.assertEqual(self.run_tool("check"), 1)
        self.assertIn("-record-reserve=true", self.runs[0])
        self.assertIn("-input-sha256", self.runs[0])
        self.assertTrue(all(cmd[1:] == self.runs[0][1:] for cmd in self.runs))
        result = corpus.load(self.out)
        self.assertEqual(
            result["flags"],
            {
                "lost_attack": 1,
                "alert_to_review": 1,
                "new_false_alert": 1,
                "coverage_loss": 1,
                "reduced_scan": 1,
                "protocol_marker_lost": 1,
                "policy_marker_lost": 1,
            },
        )
        self.assertEqual(result["counts"]["after"]["attack"]["review"], 1)
        self.assertEqual(result["counts"]["after"]["unknown"]["any_incomplete"], 1)
        self.assertEqual(result["transitions"]["unknown"], {"pass->incomplete": 1})
        for file in (self.lock, self.out):
            self.assertNotIn(b"do-not-copy", file.read_bytes())
            if os.name == "posix":
                self.assertFalse(file.stat().st_mode & 0o077)
        with self.assertRaises(FileExistsError):
            self.run_tool("check")

    def test_observation_is_not_a_label(self):
        self.a[0]["alert"] = False
        with self.assertRaisesRegex(ValueError, "reproduce observation at row 0"):
            self.run_tool("pin")
        self.assertFalse(self.lock.exists())

    def test_same_decision_still_compares_result_and_field_count(self):
        self.run_tool("pin")
        self.b = [dict(row) for row in self.a]
        self.b[0]["score"] = 0.82
        self.b[1]["fields"] -= 1
        self.assertEqual(self.run_tool("check"), 1)
        diff = corpus.load(self.out)
        self.assertEqual(diff["flags"], {"reduced_scan": 1})
        score, lost = diff["changed"]
        self.assertEqual((score["id"], score["flags"]), (0, []))
        self.assertNotEqual(
            score["before"]["result_sha256"], score["after"]["result_sha256"]
        )
        self.assertEqual((lost["id"], lost["flags"]), (1, ["reduced_scan"]))

    def test_unknown_or_incomplete_schema_is_not_a_control(self):
        self.run_tool("pin")
        for key in ("schema", "mode", "omitted", "evidence", "protocol_anomaly"):
            val = self.b[0].pop(key)
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.run_tool("check")
            self.assertFalse(self.out.exists())
            self.b[0][key] = val

    def test_bindings(self):
        self.run_tool("pin")
        original = self.lock.read_bytes()
        lock = corpus.load(self.lock)
        lock["settings"]["max-k"] = 3
        corpus.emit(self.lock, lock)
        with self.assertRaisesRegex(ValueError, "lock mismatch"):
            self.run_tool("check")
        self.lock.write_bytes(original)
        self.base.write_bytes(b"modified")
        with self.assertRaisesRegex(ValueError, "lock mismatch"):
            self.run_tool("check")
        self.base.write_bytes(b"one")
        self.a[0]["payload_bytes"] = 0
        with self.assertRaisesRegex(ValueError, "trace"):
            self.run_tool("check")
        self.assertFalse(self.out.exists())
        self.assertEqual(len(self.runs), 2)

    def test_split_checked_before_frames(self):
        manifest = Path(f"{self.data}.manifest.json")
        corpus.emit(manifest, corpus.load(manifest) | {"split": "blind"})
        self.data.with_suffix(".bin").unlink()
        with self.assertRaisesRegex(ValueError, "development"):
            self.run_tool("pin")
        self.assertFalse(self.runs)

    def test_labels_and_profile_bound_to_manifest(self):
        profile = self.root / "profile.bin"
        profile.write_bytes(b"profile")
        self.run_tool("pin", "--profile", profile)
        profile.write_bytes(b"other profile")
        with self.assertRaisesRegex(ValueError, "lock mismatch"):
            self.run_tool("check", "--profile", profile)
        profile.write_bytes(b"profile")
        labels = self.data.with_suffix(".jsonl")
        labels.write_bytes(labels.read_bytes().replace(b'"benign"', b'"attack"', 1))
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            self.run_tool("check", "--profile", profile)
        self.assertEqual(len(self.runs), 1)
        self.assertFalse(self.out.exists())

    def test_reject_unbound_results(self):
        self.run_tool("pin")
        self.b[0]["input_sha256"] = "1" * 64
        with self.assertRaisesRegex(ValueError, "input digest"):
            self.run_tool("check")
        self.b.pop()
        self.b[0]["input_sha256"] = self.a[0]["input_sha256"]
        with self.assertRaises(ValueError):
            self.run_tool("check")
        self.assertFalse(self.out.exists())

    def test_invalid_settings(self):
        for limits in (
            {"dim": 64},
            {"record-reserve": True},
            {"min-k": False},
            {"max-fields": 0},
            {"closed": True},
            {"profile": "../secret"},
        ):
            with self.subTest(limits=limits), self.assertRaises(ValueError):
                feedback.configuration("http", limits, None)
        self.assertEqual(
            feedback.configuration("payload", {"dim": 64}, None), {"dim": 64}
        )
        p = self.root / "invalid"
        p.write_text('{"max-k":1,"max-k":2}')
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.run_tool("pin", "--settings", p)
        self.assertFalse(self.runs)


if __name__ == "__main__":
    unittest.main()
