"""All strings and byte coordinates in these fixtures are synthetic."""

import hashlib
import tempfile
import unittest
from pathlib import Path

import review_wave as wave


def write(path, *rows):
    data = b"".join(wave.serialized(row) + b"\n" for row in rows)
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


class WaveTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.file = self.root / "reviews.jsonl"
        self.record = {
            "sample_id": "a1",
            "raw_length": 12,
            "sha256": "1" * 64,
            "partition": "training",
            "group": "abc",
            "input_type": "http",
            "fields": [
                {
                    "field_id": "f1",
                    "start": 1,
                    "end": 4,
                    "sha256": "2" * 64,
                    "verified": True,
                    "secvec_field_index": 0,
                },
                {
                    "field_id": "f2",
                    "start": 5,
                    "end": 7,
                    "sha256": "3" * 64,
                    "verified": False,
                    "secvec_field_index": None,
                },
            ],
            "source_label": "attack",
            "may_fit": True,
        }
        self.review = {
            "sample_id": "a1",
            "sha256": "1" * 64,
            "reviewed_label": "attack",
            "attack_family": "AtkSQLi",
            "secondary_families": [],
            "content_type": "text",
            "security_relevance": "active",
            "confidence": 0.95,
            "ambiguity_reason": None,
            "annotator_version": "independent-v1",
            "review_basis": "contextual_evidence",
            "relevant_field_ids": ["f1"],
            "evidence_intervals": [{"start": 1, "end": 4, "field_id": "f1"}],
            "training_eligible": True,
        }
        self.grant = {
            "sample_id": "a1",
            "sha256": self.record["sha256"],
            "review_sha256": wave.fingerprint(self.review),
            "field_ids": ["f1"],
            "approve_sample": True,
        }

    def combine(self, *reviews, approve=True):
        write(self.file, *reviews)
        roster = wave.index_roster([self.record])
        allowed = {}
        if reviews and approve:
            self.grant["review_sha256"] = wave.fingerprint(reviews[0])
            allowed = wave.grants([self.grant], roster)
        return wave.reconcile(roster, [self.file], allowed)

    def test_request_does_not_label_fields(self):
        out = self.combine(self.review)
        self.assertEqual([r["target"] for r in out["authorized"]], ["sample"])
        self.assertEqual(out["fields"], [])
        self.assertEqual(out["reviews"][0]["review"], self.review)

    def test_only_independently_labelled_bound_field(self):
        self.grant["approve_sample"] = False
        f = {k: self.review[k] for k in wave.FIELD_KEYS if k != "field_id"}
        f.update(field_id="f1", training_eligible=True)
        self.review["field_reviews"] = [f]
        out = self.combine(self.review)
        self.assertEqual(out["authorized"][0]["field_id"], "f1")
        self.assertEqual(out["authorized"][0]["index"], 0)
        self.assertEqual(out["authorized"][0]["field_sha256"], "2" * 64)
        del f["training_eligible"]
        self.assertFalse(self.combine(self.review)["authorized"])
        f["training_eligible"] = True
        self.record["fields"][0]["verified"] = False
        self.assertFalse(self.combine(self.review)["authorized"])

    def test_eligibility_needs_both_sides(self):
        self.assertFalse(self.combine(self.review, approve=False)["authorized"])
        for patch in (
            {"training_eligible": False},
            {"confidence": 0.89},
            {"ambiguity_reason": "unresolved"},
        ):
            self.assertFalse(self.combine({**self.review, **patch})["authorized"])
        del self.review["training_eligible"]
        self.assertFalse(self.combine(self.review)["authorized"])
        self.assertEqual(self.combine()["missing"], [{"sample_id": "a1"}])

    def test_invalid_results_are_quarantined(self):
        for patch in (
            {"sha256": "3" * 64},
            {"review_basis": "detector"},
            {"risk_score": 1.0},
            {"confidence": True},
            {"security_relevance": "none"},
            {"attack_family": None},
            {"training_eligible": 1},
            {"field_ids": []},
            {"relevant_field_ids": ["outside"]},
            {"relevant_field_ids": ["f1", "f2"]},
            {"evidence_intervals": []},
            {"evidence_intervals": [{"start": 1, "end": 5, "field_id": "f1"}]},
            {"evidence_intervals": [{"start": 2, "end": 2, "field_id": "f1"}]},
            {"evidence_intervals": [{"start": True, "end": 2, "field_id": "f1"}]},
            {"evidence_intervals": [{"start": 1, "end": 13, "field_id": None}]},
        ):
            with self.subTest(keys=patch.keys()):
                result = self.combine({**self.review, **patch})
                self.assertTrue(result["conflicts"])
                self.assertFalse(result["authorized"])

    def test_duplicate_or_conflicting_results(self):
        for label, cause in (
            ("attack", "duplicate"),
            ("unknown", "conflicting ballots"),
        ):
            other = {**self.review, "reviewed_label": label}
            out = self.combine(self.review, other)
            self.assertFalse(out["reviews"])
            self.assertEqual(out["conflicts"][0]["reason"], cause)
            self.assertEqual(len(out["conflicts"][0]["submissions"]), 2)
            self.assertFalse(out["authorized"])

    def test_source_disagreement_preserved(self):
        self.record["source_label"] = "benign"
        out = self.combine(self.review)
        self.assertFalse(out["authorized"])
        self.assertEqual(out["conflicts"][0]["reason"], "source disagreement")
        self.assertEqual(out["reviews"][0]["review"]["reviewed_label"], "attack")
        self.assertEqual(self.record["source_label"], "benign")

    def test_unknown_is_never_collapsed(self):
        for label in ("ambiguous", "unknown", "protocol_anomaly", "business_anomaly"):
            r = {
                **self.review,
                "reviewed_label": label,
                "attack_family": None,
                "security_relevance": "unclear",
                "ambiguity_reason": "no context",
            }
            out = self.combine(r)
            self.assertEqual(out["reviews"][0]["review"]["reviewed_label"], label)
            self.assertFalse(out["authorized"])
            if label in ("unknown", "ambiguous"):
                self.assertFalse(out["conflicts"])

    def test_roster_isolation(self):
        other = {
            **self.record,
            "sample_id": "a2",
            "sha256": "4" * 64,
            "partition": "development",
        }
        for rows in (
            [self.record, self.record],
            [self.record, other],
            [self.record, {**self.record, "sample_id": "a2"}],
            [{**self.record, "input_type": "payload"}],
            [{**self.record, "fields": self.record["fields"] * 2}],
            *[
                [{**self.record, "partition": part}]
                for part in (
                    "calibration",
                    "diagnostics",
                    "validation",
                    "cross_application_test",
                    "sealed_final",
                )
            ],
        ):
            with self.assertRaises(ValueError):
                wave.index_roster(rows)
        self.record["partition"] = "development"
        with self.assertRaises(ValueError):
            self.combine(self.review)
        self.assertFalse(self.combine(self.review, approve=False)["authorized"])

    def test_pins_stale_grants_and_json(self):
        self.file.write_bytes(b'{"sample_id":"a1","sample_id":"a2"}\n')
        with self.assertRaises(ValueError):
            list(wave.read_rows(self.file))
        r = wave.index_roster([self.record])
        write(self.file, {**self.review, "confidence": 1})
        with self.assertRaises(ValueError):
            wave.reconcile(r, [self.file], wave.grants([self.grant], r))
        with self.assertRaises(ValueError):
            wave.grants([self.grant, self.grant], r)
        with self.assertRaises(ValueError):
            list(wave.read_rows(self.file, "0" * 64))
        with self.assertRaises(ValueError):
            self.combine({**self.review, "sample_id": "unknown"}, approve=False)

    def test_round_trip_multiple_shards(self):
        r, dst = self.root / "roster", self.root / "results"
        pin = write(r, self.record)
        write(self.file, self.review)
        args = [
            "--roster",
            str(r),
            "--roster-sha256",
            pin,
            "--out",
            str(dst),
            str(self.file),
        ]
        result = wave.main(args)
        self.assertEqual((result["reviews"], result["authorized"]), (1, 0))
        with self.assertRaises(ValueError):
            wave.main(args)
        other = self.root / "second"
        write(other, self.review)
        args[5] = str(self.root / "second-import")
        self.assertEqual(wave.main(args + [str(other)])["conflicts"], 1)
