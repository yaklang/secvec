"""Standard-library tests for the offline benchmark readers, metrics and guards."""

import io
import itertools
import json
import random
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from bench_metrics import match_fields
from corpus import (
    FRAME,
    Source,
    Writer,
    annotation,
    dump,
    emit,
    file_sha,
    frames,
    load,
    rows,
    sha,
)
from dedup import tokens
from isolation import canonical, check, curate, prefix_pairs, windows
from performance import Run, check_summary, nearest
from score import evaluate, options, publish, read_jsonl


class Data(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = Path(folder.name)

    def make(self, name, entries, kind="http", split="development", project=None):
        base = self.dir / name
        project = project or name
        src = Source(
            project,
            "https://fixtures.invalid",
            "v1",
            "CC0-1.0",
            sha(project.encode()),
            "unit test",
            project,
            project,
        )
        with Writer(base, kind, [src], version="test.v1", split=split) as w:
            for i, entry in enumerate(entries):
                raw, label, *other = entry
                kw = {
                    "source": project,
                    "original": label,
                    "label": label,
                    "confidence": "high",
                    "application": project,
                    "template": f"{name}/{i}",
                    "parent": sha(raw),
                    "basis": "test assignment",
                }
                if other:
                    kw.update(other[0])
                w.add(raw, **kw)
        return base

    def results(self, path, updates):
        out = self.dir / f"{path.name}-{len(list(self.dir.glob('*.run')))}.run"
        with out.open("wb") as f:
            for (r, b), overrides in zip(rows(path), updates, strict=True):
                x = {
                    "id": r["id"],
                    "bytes": len(b),
                    "y": r["y"],
                    "mode": r["input_type"],
                    "input_sha256": r["sha256"],
                    "alert": False,
                    "review": False,
                    "incomplete": False,
                    "issues": 0,
                }
                x.update(overrides)
                f.write(dump(x) + b"\n")
        return out

    def args(self, bench, path, run, *extra):
        return options().parse_args(
            [bench, "--corpus", str(path), "--rows", str(run), "--revision", "unit", *map(str, extra)]
        )


class Corpus(Data):
    def test_preserves_binary_headers_and_offsets(self):
        request = b"POST / HTTP/1.1\r\nX-Test: One\r\nX-Test: Two\r\n\r\n%20\0\xff"
        field = annotation("form_value", "form", "part", request.index(b"%20"), b"%20", b" ", layers=["url"])
        p = self.make("wire", [(request, "benign", {"fields": [field]}), (request, "benign")])
        ((r, b),) = list(rows(p))
        self.assertEqual(request, b)
        self.assertEqual(r["raw_bytes"], {"offset": FRAME.size, "length": len(request)})
        self.assertEqual(p.with_suffix(".normalized").read_bytes(), b" ")
        m = p.with_suffix(".manifest.json")
        self.assertEqual(load(m)["exact_duplicates_removed"], 1)
        p.with_suffix(".normalized").write_bytes(b"?")
        with self.assertRaisesRegex(ValueError, "checksum"):
            list(rows(p))
        v = load(m)
        v["files"]["normalized"]["sha256"] = sha(b"?")
        emit(m, v)
        with self.assertRaisesRegex(ValueError, "normalized bytes"):
            list(rows(p))

    def test_reject_conflict_or_unfinished_input(self):
        with self.assertRaisesRegex(ValueError, "conflicting"):
            self.make("mix", [(b"different context", "benign"), (b"different context", "attack")])
        self.assertFalse((self.dir / "mix.manifest.json").exists())
        stream = self.dir / "bad.bin"
        for body in (b"short", FRAME.pack(0, 0, 2) + b"x", FRAME.pack(0, 2, 1) + b"x", FRAME.pack(0, 0, 200)):
            stream.write_bytes(body)
            with self.assertRaises(ValueError):
                list(frames(stream, limit=3))
        with self.assertRaisesRegex(ValueError, "empty"):
            self.make("empty", [])

    def test_publication_and_json(self):
        out = self.dir / "new"
        with self.assertRaises(ValueError), publish(out) as f:
            f.write(b"partial")
            raise ValueError()
        self.assertFalse(out.exists())
        with publish(out) as f:
            f.write(b"once")
        with self.assertRaises(FileExistsError), publish(out):
            pass
        for bad in (b'{"x":1,"x":2}', b'{"value":Infinity}', b"null", b"[]", b"{}"):
            out.write_bytes(bad)
            with self.assertRaises(ValueError):
                list(read_jsonl(out))

    def test_wild_byte_coordinates(self):
        from wild import convert

        row = {
            "id": "item",
            "payload": "一Z",
            "source": "fixture",
            "split": "wild_holdout",
            "label": "AtkExample",
            "is_needle": True,
            "needle_start": 3,
            "needle_end": 4,
        }
        source = self.dir / "wild"
        dest = self.dir / "development"
        source.write_bytes(dump(dict(row, split="wild_train")) + b"\n" + dump(row) + b"\n")
        convert(source, dest)
        meta = load(dest / "labels.jsonl")
        self.assertEqual(meta["split"], "development")
        self.assertEqual(meta["field_annotations"][0]["encoded_sha256"], sha(b"Z"))
        ((i, y, _, raw),) = list(frames(dest / "requests.bin"))
        self.assertEqual((i, y, raw), (1, 1, "一Z".encode()))
        source.write_bytes(dump(dict(row, needle_end=5)))
        with self.assertRaisesRegex(ValueError, "reference span"):
            convert(source, self.dir / "broken")
        self.assertFalse((self.dir / "broken" / "requests.bin").exists())


class Metrics(Data):
    def test_zero_label_does_not_define_benign_http(self):
        # The corpus registry can project protocol anomalies onto y=0.
        # The unpaired scorer must keep their alerts out of benign rates.
        p = self.make("http", [
            (b"ok", "benign"),
            (b"pending review", "benign"),
            (b"framing", "protocol_anomaly"),
            (b"pending", "attack"),
            (b"alert", "attack"),
        ])
        run = self.results(p, [
            {},
            {"review": True, "incomplete": True, "issues": 4096},
            {"alert": True},
            {"review": True},
            {"alert": True},
        ])
        score = evaluate(self.args("B08", p, run))["metrics"]
        self.assertEqual(score["labels"]["protocol_anomaly"]["counts"]["alert"], 1)
        self.assertEqual(score["false_positive_rate"]["rate"], 0)
        self.assertEqual(score["benign_review_rate"]["rate"], 1 / 2)
        self.assertEqual(score["benign_incomplete_review_rate"]["rate"], 1 / 2)
        self.assertEqual(score["recall"]["rate"], 1 / 2)

    def test_separate_alert_review_policy_protocol_and_gap(self):
        labels = (
            ["attack"] * 3 + ["benign"] * 6 + ["unknown", "business_anomaly", "ambiguous", "protocol_anomaly"]
        )
        p = self.make("http", [(str(i).encode(), v) for i, v in enumerate(labels)])
        run = self.results(
            p,
            [
                {"alert": True, "policy_violation": 1},
                {"review": True},
                {"incomplete": True},
                {"alert": True},
                {"review": True, "review_reasons": 24},
                {"incomplete": True, "issues": 3},
                {"policy_violation": 1},
                {"protocol_anomaly": True, "interrupted": True},
                {},
                *([{"alert": True}] * 4),
            ],
        )
        score = evaluate(self.args("B08", p, run))["metrics"]
        self.assertEqual(
            score["disposition"]["benign"],
            dict(alert=1, review=1, incomplete=1, policy_only=1, protocol_only=1, **{"pass": 1}),
        )
        self.assertEqual(score["recall"]["rate"], 1 / 3)
        counts = score["overall"]["counts"]
        self.assertEqual(counts["alert_and_policy"], 1)
        self.assertEqual(counts["policy_without_alert"], 1)
        self.assertEqual(counts["alert_or_policy"], counts["alert"] + 1)
        self.assertEqual(score["false_positive_rate"]["rate"], 1 / 6)
        self.assertEqual(score["benign_complete_review_rate"]["rate"], 1 / 6)
        self.assertEqual(score["benign_incomplete_review_rate"]["rate"], 0)
        self.assertEqual(score["labels"]["benign"]["counts"]["protocol_or_container_incomplete"], 1)
        self.assertEqual(score["labels"]["benign"]["counts"]["budget_or_coding_incomplete"], 0)
        self.assertEqual(score["benign_alert_or_review_rate"]["rate"], 2 / 6)
        self.assertEqual(score["review_reason_combinations"]["benign"], {"24": 1})
        self.assertEqual(score["review_reason_combinations"]["attack"], {"unrecorded": 1})
        self.assertEqual(score["benign_non_pass_rate"]["rate"], 5 / 6)
        self.assertEqual(score["benign_review_or_incomplete_nonalert_rate"]["rate"], 2 / 6)
        self.assertEqual(score["precision_known_labels"]["rate"], 1 / 2)
        self.assertEqual(score["issue_masks"], {"1": 1, "2": 1})
        self.assertEqual(score["overall"]["complete_rate"]["n"], 11)

    def test_payload_legacy_and_span_boundaries(self):
        f = annotation("payload", "text", "", 1, b"bc", evidence=True, label="attack")
        p = self.make(
            "payload",
            [(b"abcd", "attack", {"fields": [f], "metadata": {"family": "example"}}), (b"c", "benign")],
            kind="payload",
        )
        for start, expected in ((2, 1), (3, 0)):
            run = self.results(
                p,
                [
                    {
                        "detected": True,
                        "alert": True,
                        "family": "example",
                        "classifier_family": "different",
                        "evidence": [
                            {"byte_start": start, "byte_end": 4},
                            {"byte_start": 0, "byte_end": 4, "localized": False},
                        ],
                    },
                    {"detected": True, "review": True},
                ],
            )
            m = evaluate(self.args("B01", p, run))["metrics"]
            self.assertEqual(m["classifier_detected_false_positive_rate"]["rate"], 1)
            self.assertEqual(m["false_positive_rate"]["rate"], 0)
            self.assertEqual(m["payload_evidence"]["alert_overlap_rate"]["n"], expected)
            self.assertEqual(m["family"]["alert_correct"], 1)
            self.assertEqual(m["family"]["detected_correct"], 0)

    def test_bad_replays_are_rejected(self):
        p = self.make("guard", [(b"hello", "unknown")])
        for bad in (
            {"id": True},
            {"bytes": 4},
            {"mode": "payload"},
            {"y": 1},
            {"input_sha256": sha(b"other")},
            {"review": True, "alert": True},
            {"review_reasons": 1},
            {"review": True, "review_reasons": True},
            {"review": True, "review_reasons": 1 << 16},
            {"incomplete": 0},
            {"k": 4, "fields": 3},
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                evaluate(self.args("B07", p, self.results(p, [bad])))
        run = self.results(p, [{}])
        run.write_bytes(run.read_bytes() * 2)
        with self.assertRaises(ValueError):
            evaluate(self.args("B02", p, run))

    def test_original_labels_cannot_be_replaced(self):
        p = self.make("audit", [(b"first", "unknown")])
        run = self.results(p, [{"alert": True}])
        ((r, _b),) = list(rows(p))
        extra = self.dir / "audit.labels"
        r["reviewed_label"] = "ambiguous"
        emit(extra, r)
        args = self.args("B08", p, run, "--labels", extra)
        self.assertEqual(evaluate(args)["metrics"]["labels"]["ambiguous"]["counts"]["alert"], 1)
        r["original_label"] = "invented"
        emit(extra, r)
        with self.assertRaisesRegex(ValueError, "published origin"):
            evaluate(args)

    def test_csic_raw_positive_does_not_imply_attack(self):
        p = self.make("legacy", [(b"record", "attack")])
        legacy = self.dir / "unversioned.bin"
        legacy.write_bytes(FRAME.pack(0, 1, 6) + b"record")
        run = self.results(p, [{"alert": True}])
        args = options().parse_args(
            [
                "B09",
                "--framed",
                str(legacy),
                "--dataset",
                "csic.dev",
                "--positive-label",
                "ambiguous",
                "--rows",
                str(run),
                "--revision",
                "test",
            ]
        )
        m = evaluate(args)["metrics"]
        self.assertIsNone(m["recall"]["rate"])
        self.assertEqual(m["raw_positive_projection"]["alert_rate"]["n"], 1)
        args.positive_label = "attack"
        with self.assertRaisesRegex(ValueError, "mixed CSIC"):
            evaluate(args)
        args.positive_label = "ambiguous"
        args.framed = p.with_suffix(".bin")
        with self.assertRaisesRegex(ValueError, "--corpus"):
            evaluate(args)

    def test_protocol_expectations(self):
        entries = [
            (str(i).encode(), "unknown", {"coverage": k})
            for i, k in enumerate(
                ("complete", "trusted_decoded", "input_missing", "partial", "unsupported", "decode_limit")
            )
        ]
        p = self.make("coverage", entries)
        run = self.results(p, [{}, {"incomplete": True}, {}, *([{"incomplete": True}] * 3)])
        self.assertEqual(
            evaluate(self.args("B05", p, run))["metrics"]["coverage"],
            {"complete_expected": 2, "gap_expected": 4, "unexpected_gap": 1, "unreported_gap": 1},
        )

    def test_role_and_normalization_groups(self):
        entries = []
        for raw, role, depth in [
            (b"X", "query_value", 0),
            (b"%58", "query_value", 1),
            (b"x=X", "cookie_value", 0),
        ]:
            f = annotation(
                role,
                "fixture",
                "x",
                len(raw) - 1 if depth == 0 else 0,
                b"X" if depth == 0 else raw,
                b"X",
                layers=["url"] * depth,
            )
            entries.append((raw, "benign", {"fields": [f], "metadata": {"pair_group": "one"}}))
        p = self.make("roles", entries)
        run = self.results(p, [{}, {"review": True}, {"alert": True}])
        for bench in ("B03", "B06"):
            result = evaluate(self.args(bench, p, run))["metrics"]["pairs"]
            self.assertEqual(result["decision_varies_by_role"], 1)
            self.assertEqual(result["decision_varies_by_depth"], 1)

    def test_frozen_blind_settings(self):
        p = self.make("held", [(b"request", "benign")], split="blind")
        run = self.results(p, [{}])
        args = self.args("B10", p, run)
        with self.assertRaisesRegex(ValueError, "freeze"):
            evaluate(args)
        lock = self.dir / "frozen"
        settings = self.dir / "settings"
        emit(settings, {"max_k": 5})
        emit(
            lock,
            {
                "revision": "unit",
                "manifests": [file_sha(p.with_suffix(".manifest.json"))],
                "config_sha256": file_sha(settings),
            },
        )
        args.freeze = lock
        args.config = settings
        self.assertEqual(evaluate(args)["dataset"]["freeze_sha256"], file_sha(lock))
        emit(settings, {"max_k": 6})
        with self.assertRaisesRegex(ValueError, "config"):
            evaluate(args)
        args.revision = "later"
        with self.assertRaisesRegex(ValueError, "candidate"):
            evaluate(args)

    def test_comparison_diff_omits_names(self):
        p = self.make("paired", [(b"wire", "benign"), (b"wire 2", "attack")])
        a = self.results(p, [{}, {}])
        b = self.results(p, [{"alert": True, "retained": [{"name": "private"}]}, {}])
        args = self.args("B12", p, b, "--previous", a, "--previous-revision", "old")
        delta = io.BytesIO()
        c = evaluate(args, delta)["comparison"]
        self.assertEqual(c["changed"]["any"], 1)
        self.assertEqual(c["disposition_transitions"]["benign"]["pass->alert"], 1)
        self.assertNotIn(b"private", delta.getvalue())
        self.assertEqual(json.loads(delta.getvalue())["ordinal"], 0)


class FieldRanking(Data):
    def sample(self, role="cookie_name", name="key", occurrence=1):
        sel = {"location": "cookie", "name": name, "occurrence": occurrence}
        a = annotation(role, "cookie", name, 0, b"key", selector=sel, label="attack", evidence=True)
        p = self.make("cookie", [(b"key=value", "attack", {"fields": [a]})])
        return p, dict(sel, index=1, component="name", rank=1)

    def test_name_only_value_pair_and_occurrence(self):
        p, field = self.sample()
        for change, expected, wrong, miss in [
            ({"component": "value"}, 0, 1, 0),
            ({"component": "pair"}, 1, 0, 0),
            ({"occurrence": 0}, 0, 0, 0),
            ({"rank": 0}, 0, 0, 1),
            ({"truncated": True}, 1, 0, 0),
        ]:
            candidate = field | change
            run = self.results(
                p, [{"candidates": [candidate], "retained": [candidate] if candidate["rank"] else []}]
            )
            result = evaluate(self.args("B04", p, run))["metrics"]["selection"]["evidence"]
            self.assertEqual(result["request_at_k"]["1"]["n"], expected)
            self.assertEqual(
                result["usable_request_at_k"]["1"]["n"], 0 if change.get("truncated") else expected
            )
            self.assertEqual(result["counts"]["wrong_component"], wrong)
            self.assertEqual(result["counts"]["ranking_miss"], miss)

    def test_rank_cutoff_and_malformed_rows(self):
        p, field = self.sample()
        first = dict(field, index=0, occurrence=0)
        second = dict(field, rank=2)
        run = self.results(p, [{"candidates": [first, second], "retained": [second, first], "k": 2}])
        rank = evaluate(self.args("B04", p, run))["metrics"]["selection"]["evidence"]["field_at_k"]
        self.assertEqual(rank["1"]["n"], 0)
        self.assertEqual(rank["2"]["n"], 1)
        ((rec, b),) = list(rows(p))
        for bad in (
            {},
            [None],
            [{"name": "x"}],
            [dict(field, component="missing")],
            [field, field],
            [second],
            [{k: v for k, v in field.items() if k != "name"}],
        ):
            with self.assertRaises(ValueError):
                match_fields(rec, {"retained": bad}, b)

    def test_unmapped_evidence_still_counts(self):
        f = annotation("xml", "text", "", 0, b"data", evidence=True, label="attack")
        p = self.make("xml", [(b"data", "attack", {"fields": [f]})])
        run = self.results(p, [{"candidates": [], "retained": [], "k": 0}])
        result = evaluate(self.args("B04", p, run))["metrics"]["selection"]["evidence"]
        self.assertEqual(result["request_at_k"]["1"]["rate"], 0)
        self.assertEqual(result["counts"]["unmapped"], 1)

    def test_json_escaped_key_uses_original_spelling(self):
        raw = b'{"\\u006bey":"value"}'
        encoded = raw[2:10]
        sel = {"location": "json", "name": "key", "occurrence": 0}
        f = annotation(
            "json_key",
            "json",
            "key",
            2,
            encoded,
            b"key",
            selector=sel,
            evidence=True,
            label="attack",
            layers=["json"],
        )
        p = self.make("json", [(raw, "attack", {"fields": [f]})])
        ((r, b),) = list(rows(p))
        cand = dict(sel, component="name", index=0, rank=1)
        self.assertEqual(match_fields(r, {"alert": False, "retained": [cand]}, b)[0]["rank"], 0)
        cand["name"] = encoded.decode("ascii")
        self.assertEqual(match_fields(r, {"alert": False, "retained": [cand]}, b)[0]["rank"], 1)


class Isolation(Data):
    def test_prefix_search_is_exact(self):
        rng = random.Random(73)
        sets = [set(rng.sample(range(16), rng.randrange(1, 16))) for _ in range(70)]
        for t in (0.2, 0.6, 0.9, 1):
            expected = {
                (i, j)
                for i, j in itertools.combinations(range(len(sets)), 2)
                if len(sets[i] & sets[j]) / len(sets[i] | sets[j]) >= t
            }
            actual = {tuple(sorted(p)) for p in prefix_pairs(sets, t)}
            self.assertEqual(actual, expected)

    def test_group_source_and_time_guards(self):
        a = self.make(
            "setA",
            [(b"one item", "benign", {"metadata": {"observed_at": "2025-01-01T02:00:00+01:00"}})],
            "payload",
            "train",
            "duplicate",
        )
        b = self.make("setB", [(b"ONE ITEM", "benign")], "payload", "blind", "duplicate")
        report = check([a, b])
        self.assertFalse(report["ok"])
        self.assertEqual(report["violations"]["source_group"], 1)
        self.assertEqual(report["violations"]["near"], 1)
        early = {"start": "2025-01-01T01:00:00Z", "end": "2025-01-01T02:00:00Z"}
        late = {"start": early["end"], "end": "2026-01-01T01:00:00Z"}
        self.assertTrue(check([a], periods={"train": early})["ok"])
        self.assertEqual(check([b], periods={"blind": late})["violations"]["missing_observation_time"], 1)
        with self.assertRaises(ValueError):
            windows({"train": early, "blind": early})
        with self.assertRaises(ValueError):
            windows({"train": late, "blind": early})

    def test_curate_binary_and_near_duplicates(self):
        p = self.make(
            "source",
            [
                (b"one two three four", "benign"),
                (b"One Two Three four", "benign"),
                (b"\xff", "benign"),
                (b"\xfe", "benign"),
            ],
            "payload",
        )
        self.assertNotEqual(tokens(b"\xff"), tokens(b"\xfe"))
        out = self.dir / "new"
        stats = curate(p, out, "curated")
        self.assertEqual(stats["retained"], 3)
        self.assertEqual([b for _, b in rows(out)], [b"one two three four", b"\xff", b"\xfe"])
        prefix = b"POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n"
        self.assertNotEqual(
            canonical({"input_type": "http"}, prefix + b'{"x":"a","x":"b"}'),
            canonical({"input_type": "http"}, prefix + b'{"x":"b"}'),
        )


class Performance(Data):
    def test_b11_complete_rates_and_times(self):
        summary = self.dir / "summary"
        file = self.dir / "times"
        ticks = [12, 14]
        digest = sha(b"fixture")
        s = dict(
            schema="secvec.http.bench.v2",
            settings={"workers": 1, "runs": 1},
            input_sha256=digest,
            run=1,
            seconds=2,
            requests=2,
            incomplete=1,
            input_bytes=15,
            complete_input_bytes=10,
            payload_bytes=9,
            complete_payload_bytes=6,
            process_cpu_ns=240,
            requests_per_second=1,
            complete_requests_per_second=0.5,
            input_Mbit_per_second=60e-6,
            complete_input_Mbit_per_second=40e-6,
            payload_Mbit_per_second=36e-6,
            complete_payload_Mbit_per_second=24e-6,
            incomplete_reasons={"limit": 1},
            by_label={"benign": {"alert": 0, "review": 1}},
            **nearest(ticks),
        )
        emit(summary, s)
        file.write_bytes(
            b"".join(
                dump(
                    {
                        "id": i,
                        "y": 0,
                        "bytes": n,
                        "ns": [ticks[i]],
                        "fields": 2,
                        "k": 1,
                        "issues": i,
                        "payload_bytes": k,
                        "alert": False,
                        "incomplete": bool(i),
                        "review": bool(i),
                    }
                )
                + b"\n"
                for i, (n, k) in enumerate(((10, 6), (5, 3)))
            )
        )
        run = Run(summary, file, "test", digest)
        for i, row in enumerate(read_jsonl(file)):
            run.check(row, i, i, 0, b" " * row["bytes"])
        result = run.results()
        self.assertEqual(result["medians"]["cpu_ns_per_request"]["median"], 120)
        self.assertEqual(result["coverage"]["complete_payload_bytes"], 6)
        self.assertEqual(result["latency"]["fields"]["2..3"]["p999_ns"], 14)
        with self.assertRaisesRegex(ValueError, "denominator"):
            check_summary(dict(s, complete_input_Mbit_per_second=s["input_Mbit_per_second"]), digest)
        with self.assertRaisesRegex(ValueError, "worker"):
            check_summary(dict(s, settings={"workers": 2}), digest)
        cached = dict(
            s,
            settings=dict(s["settings"], user_agent_cache_entries=32),
            user_agent_cache_lookups=1,
            user_agent_cache_hits=0,
            user_agent_reused_bytes=0,
        )
        check_summary(cached, digest)
        for change in (
            {"user_agent_cache_hits": 2},
            {"user_agent_reused_bytes": 1},
            {"user_agent_cache_lookups": 3},
            {"settings": {"workers": 1, "user_agent_cache_entries": 0}},
        ):
            with self.assertRaisesRegex(ValueError, "User-Agent"):
                check_summary(cached | change, digest)


if __name__ == "__main__":
    unittest.main()
