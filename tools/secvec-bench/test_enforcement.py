import hashlib
import io
import json
import math
import struct
import tempfile
import unittest
from pathlib import Path

import enforcement as e


def fixture(i=0, *, y=0, alert=False, block=False, partial=False, p=0.2):
    b = b"GET / HTTP/1.1\r\n\r\n"
    rec = {
        "id": i,
        "y": y,
        "sha256": hashlib.sha256(b).hexdigest(),
        "reviewed_label": "attack" if y else "benign",
        "original_label": str(y),
        "label_confidence": "unreviewed",
    }
    current = {
        "schema": e.SCHEMA,
        "id": i,
        "y": y,
        "mode": "http",
        "bytes": len(b),
        "input_sha256": rec["sha256"],
        "input": "partial" if partial else "complete",
        "alert": alert,
        "incomplete": False,
        "review": False,
        "policy_violation": 0,
        "issues": 0,
        "protocol_anomaly": False,
        "fields": 1,
        "k": 1,
        "shadow": {
            "action": "REVIEW"
            if partial
            else "WOULD_BLOCK"
            if block
            else "OBSERVE"
            if alert
            else "ALLOW",
            "status": 65 if partial else 0,
            "issues": 0,
            "reasons": 12
            if partial and alert
            else 13
            if partial
            else 0
            if block
            else 128
            if alert
            else 1,
            "request_score": p,
            "value_score": 0.98 if block else 0,
            "field_risk": 0.98 if block else 0,
            "request_hit": alert,
            "scored": True,
            "value_tested": block,
            "value_high": block,
            "request_high": block,
            "rank": int(block),
            "index": 0,
            "behavior": 4 if block else 0,
            "basis": 1 if block else 0,
            "container": "query" if block else "",
            "role": 1,
            "track": 0,
            "encoding_depth": 0,
            "location": "query" if block else "",
            "source": "behavior" if block else "",
            "family": "AtkSQLi" if block else "",
        },
    }
    old = dict(current, schema="secvec.replay.v1")
    del old["shadow"]
    return rec, old, current


class TestEnforcement(unittest.TestCase):
    def test_iid_upper(self):
        self.assertIsNone(e.upper95(0, 0))
        with self.assertRaises(ValueError):
            e.upper95(2, 1)
        self.assertEqual(e.upper95(4, 4), 1)
        self.assertAlmostEqual(e.upper95(0, 760000) * 1e6, 3.94174522282)
        self.assertAlmostEqual(e.upper95(27, 20600), 0.0018070345503356, 12)
        for k in range(17):
            p = e.upper95(k, 17)
            cdf = sum(
                math.comb(17, x) * p**x * (1 - p) ** (17 - x) for x in range(k + 1)
            )
            self.assertAlmostEqual(cdf, 0.05, 11)
        t = e.false_blocks(0, 760000)["targets"][-1]
        self.assertTrue(t["observed_within"])
        self.assertFalse(t["iid_upper_within"])
        self.assertEqual(t["zero_error_min_n"], 2995731)

    def test_origins_and_abstention(self):
        a = e.Assessment()
        for i, (y, alert, block, partial) in enumerate(
            [
                (0, True, False, False),
                (1, True, True, False),
                (1, True, False, True),
                (0, False, False, False),
                (1, False, False, False),
                (0, True, True, False),
            ]
        ):
            r, prev, current = fixture(
                i, y=y, alert=alert, block=block, partial=partial
            )
            a.add(r, prev, current, family="AtkSQLi")
        r, prev, current = fixture(6)
        r["reviewed_label"] = "ambiguous"
        a.add(r, prev, current)
        d = a.report()
        self.assertEqual(d["detection"]["recall"]["rate"], 2 / 3)
        self.assertEqual(
            d["complete_detection_full_denominator"]["recall"]["rate"], 1 / 3
        )
        self.assertEqual(d["blocking"]["recall"]["rate"], 1 / 3)
        self.assertEqual(d["blocking"]["fpr"]["rate"], 1 / 3)
        self.assertEqual(d["blocking"]["precision"]["rate"], 1 / 2)
        self.assertEqual(d["blocking"]["alert_coverage"]["rate"], 2 / 4)
        self.assertEqual(d["blocking"]["selective_risk"]["rate"], 2 / 4)
        self.assertEqual(d["review"]["n"], 0)
        self.assertEqual(d["policy_review"]["n"], 1)
        self.assertEqual(d["unknown"]["n"], 1)
        self.assertEqual(d["incomplete"]["n"], 1)
        self.assertEqual(d["detector_incomplete"]["n"], 0)
        self.assertEqual(d["complete_input_byte_coverage"], 6 / 7)
        self.assertEqual(d["family"]["accuracy"]["rate"], 1 / 3)
        self.assertEqual(d["independence"]["mixed_benign_digests"], 1)
        self.assertIsNone(d["independence"]["unique_benign_false_blocks"]["rate"])
        self.assertAlmostEqual(d["calibration"]["brier"], 0.34)
        self.assertAlmostEqual(d["calibration"]["ece10"], 0.3)
        self.assertEqual(d["calibration"]["scored"], 6)
        self.assertEqual(d["unscored_labels"], 1)

    def test_duplicate_and_absent_truth(self):
        m = e.Assessment()
        for n in range(10):
            m.add(*fixture(n))
        d = m.report()
        self.assertEqual(d["independence"]["repeat_ratio"], 0.9)
        self.assertEqual(
            d["independence"]["unique_benign_false_blocks"]["denominator"], 1
        )
        self.assertIsNone(d["blocking"]["recall"]["rate"])
        self.assertIsNone(d["blocking"]["precision"]["rate"])
        self.assertIsNone(d["independence"]["independent_samples"])

    def test_inconsistent_policy(self):
        for changes in (
            {"action": "BLOCK"},
            {"value_high": False},
            {"request_high": False},
            {"status": 1},
            {"request_score": math.nan},
            {"rank": 2},
            {"behavior": 0},
            {"basis": 0},
            {"basis": 2},
            {"basis": False},
            {"container": "multipart"},
            {"location": "path", "container": "path"},
            {"encoding_depth": 2},
            {"track": 2},
            {"extra": "field name"},
            {"family": "wrong family"},
            {"role": 10},
            {"source": "review"},
            {"action": "ALLOW"},
            {"reasons": 8},
        ):
            _, _, q = fixture(alert=True, block=True)
            q["shadow"].update(changes)
            with self.assertRaises(ValueError):
                e.validate(q)
        for changes in (
            {"alert": False},
            {"input": "unknown"},
            {"incomplete": True},
            {"policy_violation": 1},
            {"protocol_anomaly": True},
            {"issues": 1},
            {"review": True},
        ):
            _, _, q = fixture(alert=True, block=True)
            q.update(changes)
            with self.assertRaises(ValueError):
                e.validate(q)

    def test_shadow_transitions(self):
        m = e.Assessment()
        r, prev, now = fixture(y=1, alert=True, block=False)
        old = fixture(y=1, alert=True, block=True)[-1]
        m.add(r, old, now)
        d = m.report()
        self.assertEqual(d["previous_blocking"]["recall"]["n"], 1)
        self.assertEqual(d["blocking"]["recall"]["n"], 0)
        self.assertEqual(d["policy_transitions"], {"attack/WOULD_BLOCK/OBSERVE": 1})
        m.add(r, prev, now)
        with self.assertRaisesRegex(ValueError, "mixed previous"):
            m.report()
        prev["shadow"] = {"name": "unvalidated field"}
        self.assertNotIn("shadow", e.view(prev))

    def test_request_line_status(self):
        r, prev, now = fixture()
        now["shadow"].update(action="REVIEW", status=67, reasons=1 | 8 | 16 | (1 << 17))
        m = e.Assessment()
        m.add(r, prev, now)
        d = m.report()
        self.assertEqual(d["protocol_anomaly"]["n"], 1)
        self.assertEqual(d["detector_protocol_anomaly"]["n"], 0)
        self.assertEqual(d["complete_input_byte_coverage"], 0)
        self.assertEqual(d["detector_byte_coverage"], 1)
        now["shadow"]["status"] = 65
        with self.assertRaisesRegex(ValueError, "protocol"):
            e.validate(now)

    def test_input_binding(self):
        with tempfile.TemporaryDirectory() as directory:
            p = Path(directory)
            b = b"GET / HTTP/1.1\r\n\r\n"
            (p / "input").write_bytes(struct.pack(">IBI", 0, 0, len(b)) + b)
            (p / "config").write_text("{}")
            _, prev, row = fixture()
            (p / "old").write_text(json.dumps(prev))
            (p / "new").write_text(json.dumps(row))
            args = e.options().parse_args(
                [
                    "B07",
                    "--framed",
                    str(p / "input"),
                    "--dataset",
                    "fixture",
                    "--positive-label",
                    "attack",
                    "--previous",
                    str(p / "old"),
                    "--previous-revision",
                    "base",
                    "--previous-config",
                    str(p / "config"),
                    "--rows",
                    str(p / "new"),
                    "--revision",
                    "next",
                    "--config",
                    str(p / "config"),
                    "--out",
                    str(p / "report"),
                ]
            )
            pairs = io.BytesIO()
            result = e.assess(args, pairs)
            self.assertEqual(result["metrics"]["rows"], 1)
            self.assertEqual(json.loads(pairs.getvalue())["previous"]["alert"], False)
            self.assertNotIn(b"GET", pairs.getvalue())
            args.pairs = args.out
            with self.assertRaisesRegex(ValueError, "different paths"):
                e.assess(args)
            args.pairs = None
            (p / "old").write_text(json.dumps(dict(prev, input_sha256="0" * 64)))
            with self.assertRaisesRegex(ValueError, "digest"):
                e.assess(args)
            (p / "old").write_text("")
            with self.assertRaises(ValueError):
                e.assess(args)

    def test_prompt_directive_and_bulk_busy_metadata(self):
        _, _, directive = fixture(y=1, alert=True, block=False)
        directive["shadow"].update(
            action="OBSERVE",
            reasons=1 << 15,
            source="behavior",
            behavior=9,
            basis=8,
            family="AtkPromptInjection",
            location="body",
            container="json",
            rank=1,
            role=3,
            field_risk=0.84,
        )
        e.validate(directive)
        for beh, fam in (
            (10, "AtkDeserialization"),
            (11, "AtkSSRF"),
            (12, "AtkAuthTamper"),
            (13, "AtkCRLF"),
            (14, ""),
        ):
            _, _, row_v035 = fixture(y=1, alert=True, block=False)
            row_v035["shadow"].update(
                action="OBSERVE",
                reasons=(1 << 15) | (1 << 16),
                status=1 << 6,
                source="behavior",
                behavior=beh,
                basis=0,
                family=fam,
                location="header",
                container="header",
                rank=1,
                role=3,
                field_risk=0.91,
            )
            e.validate(row_v035)

        _, _, busy = fixture(y=0, alert=False, block=False)
        issues = (1 << 12) | (1 << 20)
        busy.update(incomplete=True, review=True, issues=issues)
        busy["shadow"].update(
            action="REVIEW",
            status=1 | 8,
            issues=issues,
            reasons=1 | 2 | 8,
        )
        e.validate(busy)
        busy["issues"] = busy["shadow"]["issues"] = 1 << 21
        with self.assertRaisesRegex(ValueError, "unknown evidence metadata"):
            e.validate(busy)
