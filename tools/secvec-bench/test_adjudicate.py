import argparse
import base64
import tempfile
import unittest
from pathlib import Path

from adjudicate import main, sidecar
from corpus import FRAME, Source, Writer, dump, file_sha, load, rows, sha
from score import dataset, read_jsonl


def lines(path, values):
    path.write_bytes(b"".join(dump(v) + b"\n" for v in values))


class TestAdjudication(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.payloads = [b"one", b"two", b"\xff\0three", b"four", b"five"]
        self.base = self.fixture("development")
        self.packet = self.root / "packet.jsonl"
        self.out = self.root / "audit.jsonl"
        self.left, self.right = self.root / "left", self.root / "right"
        self.input = ["--corpus", self.base]
        self.replay = self.root / "results"
        self.predictions = [
            {
                "id": r["id"],
                "y": r["y"],
                "bytes": len(b),
                "input_sha256": r["sha256"],
                "alert": i == 0,
                "review": i == 1,
                "incomplete": i == 2,
            }
            for i, (r, b) in enumerate(rows(self.base))
        ]
        lines(self.replay, self.predictions)

    def fixture(self, split):
        p = self.root / split
        source = Source(
            "demo",
            "https://example.test",
            "v1",
            "MIT",
            sha(b"demo"),
            "fixture",
            "app",
            "app",
        )
        with Writer(p, "payload", [source], version="v1", split=split) as w:
            for i, b in enumerate(self.payloads):
                w.add(
                    b,
                    source="demo",
                    original="published",
                    label="attack" if i == 4 else "benign",
                    confidence="medium",
                    application="app",
                    template=sha(b),
                    parent=sha(b),
                    basis="test",
                )
        return p

    def call(self, *args):
        main([str(x) for x in args])

    def sample(self, *extra):
        self.call("sample", *self.input, "--out", self.packet, *extra)

    def ballots(self):
        entries = list(read_jsonl(self.packet))
        for author, dst in (("first", self.left), ("second", self.right)):
            lines(
                dst,
                [
                    {
                        "reviewer": sha(author.encode()),
                        "case_id": r["case_id"],
                        "label": "business_anomaly",
                        "basis": "application_schema",
                        "evidence_sha256": sha(b"contract"),
                    }
                    for r in entries
                ],
            )

    def merge(self):
        self.call(
            "merge",
            *self.input,
            "--out",
            self.out,
            "--packet",
            self.packet,
            "--left",
            self.left,
            "--right",
            self.right,
        )

    def test_stratified_packet_is_blind_reproducible_and_binary_safe(self):
        self.sample("--quota", 1, "--rows", self.replay)
        packet = list(read_jsonl(self.packet))
        self.assertTrue(all(set(e) == {"case_id", "raw_b64"} for e in packet))
        self.assertCountEqual(
            [base64.b64decode(e["raw_b64"]) for e in packet], self.payloads
        )
        note = load(sidecar(self.packet))
        self.assertEqual(
            note["counts"],
            {
                "benign/alert": 1,
                "benign/review": 1,
                "benign/incomplete": 1,
                "benign/pass": 1,
                "attack/pass": 1,
            },
        )
        first = file_sha(self.packet)
        with self.assertRaises(FileExistsError):
            self.sample()
        self.packet = self.root / "other"
        self.sample("--quota", 1, "--rows", self.replay)
        self.assertEqual(first, file_sha(self.packet))

    def test_merge_preserves_origin_projection_and_unreviewed_rows(self):
        self.sample("--quota", 1)
        self.ballots()
        votes = list(read_jsonl(self.right))
        votes[0]["label"] = "protocol_anomaly"
        lines(self.right, reversed(votes))
        self.merge()
        manifest = load(sidecar(self.out))
        self.assertEqual(manifest["counts"], {"rows": 5, "agree": 1, "disagree": 1})
        self.assertEqual(manifest["sha256"], file_sha(self.out))
        args = argparse.Namespace(corpus=self.base, labels=self.out, benchmark="B01")
        _, graded = dataset(args)
        results = [r for r, _ in graded]
        self.assertCountEqual(
            [r["reviewed_label"] for r in results],
            ["business_anomaly", "ambiguous", "benign", "benign", "benign"],
        )
        self.assertEqual([r["y"] for r in results], [0, 0, 0, 0, 1])
        self.assertEqual({r["original_label"] for r in results}, {"published"})

    def test_duplicate_reviewers_unbound_cases_and_model_votes_rejected(self):
        self.sample()
        self.ballots()
        votes = list(read_jsonl(self.right))
        variants = [votes[:-1], votes + [votes[0]], list(read_jsonl(self.left))]
        for changes in (
            {"case_id": sha(b"alien")},
            {"basis": "detector"},
            {"reviewer": sha(b"other")},
            {"basis": "insufficient", "evidence_sha256": None},
            {"label": "error"},
            {"score": 0.9},
            {"evidence_sha256": None},
        ):
            variants.append([dict(votes[0], **changes), *votes[1:]])
        for invalid in variants:
            lines(self.right, invalid)
            with self.assertRaises(ValueError):
                self.merge()
            self.assertFalse(self.out.exists())
            self.assertFalse(sidecar(self.out).exists())

    def test_packet_integrity_and_replay_binding(self):
        lines(
            self.replay,
            [
                dict(self.predictions[0], input_sha256=sha(b"other")),
                *self.predictions[1:],
            ],
        )
        with self.assertRaises(ValueError):
            self.sample("--rows", self.replay)
        self.assertFalse(self.packet.exists())
        self.sample()
        self.ballots()
        docs = list(read_jsonl(self.packet))
        docs[0]["raw_b64"] = "AA=="
        lines(self.packet, docs)
        with self.assertRaises(ValueError):
            self.merge()
        # Even a consistent replacement transport digest must match source bytes.
        f = sidecar(self.packet)
        f.write_bytes(dump(dict(load(f), sha256=file_sha(self.packet))) + b"\n")
        with self.assertRaises(ValueError):
            self.merge()
        self.assertFalse(self.out.exists())

    def test_non_development_data_rejected_including_framed_shortcut(self):
        for split in ("blind", "train", "validation", "calibration"):
            p = self.fixture(split)
            alias = self.root / (split + "-alias.bin")
            alias.symlink_to(str(p) + ".bin")
            for options in (
                ["--corpus", p],
                [
                    "--framed",
                    str(p) + ".bin",
                    "--dataset",
                    "dev",
                    "--positive-label",
                    "attack",
                ],
                ["--framed", alias, "--dataset", "dev", "--positive-label", "attack"],
            ):
                self.input = options
                with self.assertRaises(ValueError):
                    self.sample()

    def test_framed_supports_ambiguous_source_and_repeated_ids(self):
        p = self.root / "legacy.bin"
        p.write_bytes(b"".join(FRAME.pack(0, 1, len(b)) + b for b in self.payloads))
        self.input = [
            "--framed",
            p,
            "--dataset",
            "legacy",
            "--positive-label",
            "ambiguous",
        ]
        self.sample()
        self.ballots()
        self.merge()
        audit = list(read_jsonl(self.out))
        self.assertEqual([a["y"] for a in audit], [1] * 5)
        self.assertEqual([a["original_label"] for a in audit], ["1"] * 5)
        self.assertEqual([a["prior_reviewed_label"] for a in audit], ["ambiguous"] * 5)
        self.assertEqual(len({a["adjudication"]["case_id"] for a in audit}), 5)


if __name__ == "__main__":
    unittest.main()
