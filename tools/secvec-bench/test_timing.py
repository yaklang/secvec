"""Synthetic controls for timing provenance and matched B11/B12 comparisons."""

from corpus import dump, file_sha, rows
from performance import Run, check_summary, nearest
from score import evaluate, read_jsonl
from test_bench import Data


def write(path, records):
    path.write_bytes(b"".join(dump(item) + b"\n" for item in records))


class Timing(Data):
    def setUp(self):
        super().setUp()
        self.path = self.make("inputs", [(b"x" * 40, "benign"), (b"z" * 24, "benign")])
        self.digest = file_sha(self.path.with_suffix(".bin"))

    def series(self, name, *, reference=False, runs=2, gap=True):
        observations = self.dir / (name + ".rows")
        summary = self.dir / (name + ".summary")
        timings = [list(range(10 + i, 10 + i + runs)) for i in range(2)]
        units = []
        for i, (rec, data) in enumerate(rows(self.path)):
            unit = {
                "id": i,
                "y": 0,
                "bytes": len(data),
                "incomplete": bool(gap and i),
                "issues": int(gap and i),
                "review": False,
                "alert": False,
                "ns": timings[i][0] if reference else timings[i],
            }
            if reference:
                unit.update(entity_bytes_read=1, interrupted=False, input_sha256=rec["sha256"])
            else:
                unit.update(payload_bytes=16, fields=i + 1, k=1)
            units.append(unit)
        write(observations, units)
        reports = []
        for j in range(runs):
            finished = 2 - int(gap)
            size = 64 - 24 * int(gap)
            doc = dict(
                schema="secvec.coraza.v1" if reference else "secvec.http.bench.v2",
                settings={"workers": 1, "runs": runs},
                input_sha256=self.digest,
                run=j + 1,
                requests=2,
                input_bytes=64,
                complete_input_bytes=size,
                seconds=1,
                warmup_requests=2,
                incomplete=int(gap),
                incomplete_reasons={"limit": 1} if gap else {},
                by_label={"benign": {"alert": 0, "review": 0, "pass": 2}},
                requests_per_second=2,
                complete_requests_per_second=finished,
                input_MB_per_second=64e-6,
                input_Mbit_per_second=64 * 8e-6,
                complete_input_Mbit_per_second=size * 8e-6,
                **nearest([values[j] for values in timings]),
            )
            if not j:
                doc["rows_sha256"] = file_sha(observations)
            if reference:
                doc.update(entity_bytes_read=2, issue_bits=["limit"])
            else:
                doc.update(
                    payload_bytes=32,
                    complete_payload_bytes=finished * 16,
                    payload_Mbit_per_second=32 * 8e-6,
                    complete_payload_Mbit_per_second=finished * 16 * 8e-6,
                )
            reports.append(doc)
        write(summary, reports)
        return observations, summary

    def inspect(self, paths):
        trace, report = paths
        run = Run(report, trace, "test", self.digest)
        for i, ((rec, raw), row) in enumerate(zip(rows(self.path), read_jsonl(trace), strict=True)):
            run.check(row, i, rec["id"], rec["y"], raw)
        run.results()
        return run

    def paired(self, *, replay=False, reference_runs=2):
        trace, summary = self.series("current", gap=False)
        old, baseline = self.series("baseline", reference=True, runs=reference_runs)
        if replay:
            trace = self.results(self.path, [{}, {}])
        args = self.args(
            "B12",
            self.path,
            trace,
            "--previous",
            old,
            "--previous-revision",
            "baseline",
        )
        args.previous_summary = baseline
        args.summary = None if replay else summary
        return args

    def test_reject_profiling_runs(self):
        _, path = self.series("profile")
        report = next(iter(read_jsonl(path)))
        for value in (True, "false", None):
            report["settings"]["profiling"] = value
            with self.assertRaisesRegex(ValueError, "profiling"):
                check_summary(report, self.digest)

    def test_decision_replay_cannot_be_a_timing_comparison(self):
        args = self.paired(replay=True)
        for baseline in (args.previous_summary, None):
            args.previous_summary = baseline
            report = evaluate(args)
            self.assertFalse(report["performance_comparison"])
            self.assertEqual(report["timing"]["scope"], "decisions_only")
            self.assertNotIn("current", report["timing"])

    def test_both_summaries_verified_with_separate_completion_totals(self):
        result = evaluate(self.paired())
        self.assertTrue(result["performance_comparison"])
        t = result["timing"]
        self.assertFalse(t["conditions"]["same_completion_totals"])
        self.assertEqual(t["conditions"]["workers"], 1)
        completed = t["conditions"]["completed_by"]
        self.assertEqual(completed["both_input_bytes"], 40)
        self.assertEqual(completed["current_only_input_bytes"], 24)
        self.assertEqual(t["current"]["verified_row_traversals"], 2)
        self.assertEqual(t["previous"]["verified_row_traversals"], 1)
        self.assertEqual(t["current"]["coverage"]["complete_input_bytes"], 64)
        self.assertEqual(t["previous"]["coverage"]["complete_input_bytes"], 40)

    def test_review_names_follow_the_bit_order_even_when_totals_match(self):
        rows_path, summary = self.series("reasons")
        data = list(read_jsonl(rows_path))
        data[1].update(review=True, review_reasons=1)
        write(rows_path, data)
        reports = list(read_jsonl(summary))
        reports[0]["rows_sha256"] = file_sha(rows_path)
        for report in reports:
            report["by_label"]["benign"].update(review=1, **{"pass": 1})
            report.update(review_bits=["coverage", "budget"], review_reasons={"coverage": 1})
        write(summary, reports)
        self.inspect((rows_path, summary))
        for report in reports:
            report["review_bits"].reverse()
        write(summary, reports)
        with self.assertRaisesRegex(ValueError, "review reasons"):
            self.inspect((rows_path, summary))

    def test_b12_rejects_mixed_traversals_workers_and_warmup(self):
        with self.assertRaisesRegex(ValueError, "traversal counts"):
            evaluate(self.paired(reference_runs=1))
        args = self.paired()
        for settings in (
            {"workers": 2},
            {"workers": True},
            {"runs": 3},
            {"format": "jsonl"},
        ):
            with self.subTest(settings=settings):
                records = list(read_jsonl(args.summary))
                for r in records:
                    r["settings"] = {"workers": 1, "runs": 2} | settings
                write(args.summary, records)
                with self.assertRaises(ValueError):
                    evaluate(args)
        args = self.paired()
        write(args.summary, [r | {"warmup_requests": 1} for r in read_jsonl(args.summary)])
        with self.assertRaisesRegex(ValueError, "warmup"):
            evaluate(args)

    def test_platform_change_prevents_a_paired_timing_claim(self):
        args = self.paired()
        reports = list(read_jsonl(args.summary))
        for item in reports:
            item["settings"].update(goos="linux", goarch="amd64")
        write(args.summary, reports)
        old = list(read_jsonl(args.previous_summary))
        write(
            args.previous_summary,
            [r | {"versions": {"platform": "linux/arm64"}} for r in old],
        )
        with self.assertRaisesRegex(ValueError, "same platform"):
            evaluate(args)

    def test_all_traversals_must_match_input_and_rows(self):
        observation = self.series("native")
        report = observation[1]
        a, b = read_jsonl(report)
        changes = [
            {"run": True},
            {"run": 1},
            {"input_sha256": "0" * 64},
            {"rows_sha256": "1" * 64},
            {"by_label": {"benign": {"pass": 1, "alert": 0, "review": 0}}},
            {"by_label": {"benign": {"pass": 2, "alert": False, "review": 0}}},
            {"complete_input_bytes": 41, "complete_input_Mbit_per_second": 41 * 8e-6},
            {
                "complete_payload_bytes": 15,
                "complete_payload_Mbit_per_second": 15 * 8e-6,
            },
            {
                "requests": 3,
                "requests_per_second": 3,
                "complete_requests_per_second": 2,
            },
            {"incomplete_reasons": {}},
            {"incomplete": True},
            {"seconds": True},
            {"complete_payload_Mbit_per_second": b["payload_Mbit_per_second"]},
            {"input_MB_per_second": b["input_Mbit_per_second"]},
            {"p50_ns": 1000},
            {"p999_ns": 0},
            {"p50_ns": 1},
            {"p50_ns": 11.0},
        ]
        for change in changes:
            with self.subTest(change=change):
                write(report, [a, b | change])
                with self.assertRaises(ValueError):
                    self.inspect(observation)

    def test_row_latency_coverage_reasons_and_bucket_integrity(self):
        trace, summary = self.series("native")
        a, b = read_jsonl(summary)
        sample = {"min": 1, "max": 1, "count": 1, "total_ns": 10}
        write(summary, [a | {"latency_by_fields": [sample, sample]}, b])
        with self.assertRaisesRegex(ValueError, "bucket"):
            self.inspect((trace, summary))
        first, last = read_jsonl(trace)
        for change in (
            {"ns": [10]},
            {"issues": 3},
            {"ns": [10, -1]},
            {"payload_bytes": -2},
        ):
            with self.subTest(change=change):
                write(trace, [first | change, last])
                write(summary, [a | {"rows_sha256": file_sha(trace)}, b])
                with self.assertRaises(ValueError):
                    self.inspect((trace, summary))
        trace, summary = self.series("ref", reference=True)
        write(
            summary,
            [s | {"incomplete_reasons": {"wrong": 1}} for s in read_jsonl(summary)],
        )
        with self.assertRaisesRegex(ValueError, "reasons"):
            self.inspect((trace, summary))

    def test_legacy_bindings_and_reference_first_timing_only(self):
        trace, summary = self.series("prior", reference=True)
        records = list(read_jsonl(summary))
        for doc in records:
            doc.pop("rows_sha256", None)
            doc["settings"].pop("runs")
        write(summary, records)
        run = self.inspect((trace, summary))
        self.assertEqual(run.results()["row_binding"], "input_sha256")
        self.assertEqual(len(run.ticks), 1)
        native = self.series("native")
        write(
            native[1],
            [{k: v for k, v in doc.items() if k != "rows_sha256"} for doc in read_jsonl(native[1])],
        )
        legacy = self.inspect(native)
        self.assertEqual(legacy.results()["row_binding"], "ordinal_id_label_size")
        with self.assertRaisesRegex(ValueError, "input-sha256"):
            evaluate(
                self.args(
                    "B12",
                    self.path,
                    native[0],
                    "--summary",
                    native[1],
                    "--previous",
                    trace,
                    "--previous-summary",
                    summary,
                    "--previous-revision",
                    "prior",
                )
            )

    def test_header_cache_includes_short_and_repeated_agents(self):
        doc = next(read_jsonl(self.series("headers")[1]))
        settings = dict(doc["settings"], header_cache_entries=32, user_agent_cache_entries=0)
        doc.update(
            settings=settings,
            header_cache_lookups=4,
            header_cache_hits=3,
            header_reused_bytes=24,
            user_agent_cache_lookups=3,
            user_agent_cache_hits=2,
            user_agent_reused_bytes=16,
        )
        check_summary(doc, self.digest)
        for change in (
            {"settings": settings | {"user_agent_cache_entries": 16}},
            {"settings": settings | {"header_cache_entries": 0}},
            {"header_cache_lookups": 3},
            {"header_cache_hits": 1},
            {"header_reused_bytes": 23},
            {"header_reused_bytes": 33},
            {"user_agent_reused_bytes": 15},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                check_summary(doc | change, self.digest)
