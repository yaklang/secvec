import tempfile
import unittest
from pathlib import Path

from corpus import dump
from scale import COUNTS, QUANTILES, TIMINGS, check_http_settings, compare, sample


def times(ns):
    return dict.fromkeys((*QUANTILES, "mean_ns"), ns)


def report(workers=1, rate=0, runs=1):
    # Two requests, one complete. The other has no decision.
    ns = 1000 // workers if not rate else 1100
    cpu = 600
    full = 8 * 8000 / ns
    settings = {
        "mode": "payload",
        "runs": runs,
        "workers": workers,
        "batch": 1,
        "arrival_per_second": rate,
    }
    r = dict.fromkeys((*COUNTS, *TIMINGS), 0)
    r.update(
        schema="secvec.scale.v1",
        settings=settings,
        run=1,
        os="linux",
        arch="amd64",
        go="go1.22",
        cgo="0",
        input_sha256="1" * 64,
        models_sha256={"payload": "2" * 64},
        engine_sha256="3" * 64,
        reference_sha256="4" * 64,
        gomaxprocs=workers,
        records=2,
        input_bytes=16,
        payload_bytes=16,
        complete_input_bytes=8,
        complete_payload_bytes=8,
        incomplete=1,
        incomplete_only=1,
        incomplete_alerts=0,
        incomplete_reviews=0,
        incomplete_issue_masks={"1": 1},
        complete_passes=1,
        elapsed_ns=ns,
        elapsed_ns_per_record=ns / 2,
        ns_per_input_byte=ns / 16,
        qps=2e9 / ns,
        complete_qps=1e9 / ns,
        input_mbps=2 * full,
        payload_mbps=2 * full,
        complete_input_mbps=full,
        complete_payload_mbps=full,
        complete_mbps_per_worker=full / workers,
        cpu_ns=cpu,
        average_cpu_cores=cpu / ns,
        complete_mbps_per_cpu_second=full * ns / cpu,
        peak_rss_bytes=None,
        service=times(80),
        end_to_end=times(100 if rate else 80),
    )
    if rate:
        r.update(
            queue=times(20),
            average_queue_depth=40 / ns,
            peak_queue_depth=1,
            after_last_arrival_ns=ns - 10**9 // rate,
            first_quarter_queue=times(20),
            last_quarter_queue=times(20),
        )
    r["groups"] = {}
    for group, n, done in (
        ("bytes/1-128", 2, 1),
        ("payload/zero_or_one_segment", 2, 1),
        ("coverage/complete", 1, 1),
        ("coverage/incomplete", 1, 0),
    ):
        g = {
            "records": n,
            "complete": done,
            "bytes": 8 * n,
            "payload_bytes": 8 * n,
            "fields": 0,
            "selected": 0,
            "alerts": 0,
            "reviews": 0,
            "complete_input_bytes": done * 8,
            "complete_payload_bytes": done * 8,
            "service": r["service"],
        }
        if rate:
            g.update(queue=r["queue"], end_to_end=r["end_to_end"])
        r["groups"][group] = g
    return r


class Scale(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def write(self, name, *rows):
        p = self.root / name
        p.write_bytes(b"".join(dump(r) + b"\n" for r in rows))
        return p

    def test_scaling(self):
        a, b = report(runs=2), report(runs=2)
        b.update(
            run=2, go_bytes_per_record=4, go_allocated_bytes_per_second=4 * b["qps"]
        )
        paths = [
            self.write("base", a, b),
            self.write("parallel", report(2)),
            self.write("fixed", report(2, 10**6)),
        ]
        result = compare(paths)
        self.assertEqual(result, compare(reversed(paths)))
        one, two, fixed = result["points"]
        self.assertEqual(one["measurements"]["go_bytes_per_record"]["median"], 2)
        self.assertEqual(two["complete_speedup"], 2)
        self.assertEqual(two["parallel_efficiency"], 1)
        self.assertEqual(fixed["offered_over_capacity"], 0.25)
        self.assertNotIn("complete_speedup", fixed)
        self.assertEqual(
            fixed["measurements"]["groups"]["coverage/incomplete"]["queue"]["p99_ns"][
                "median"
            ],
            20,
        )
        self.assertNotIn("peak_rss_bytes", one["measurements"])
        self.assertNotIn("parallel_efficiency", compare(paths[1:])["points"][0])

    def test_reject_unpaired(self):
        base = self.write("base", report())
        for key in ("reference_sha256", "input_sha256", "engine_sha256"):
            r = report(2)
            r[key] = "b" * 64
            with self.assertRaises(ValueError):
                compare([base, self.write("other", r)])
        for edit in ("model", "config"):
            r = report(2)
            if edit == "model":
                r["models_sha256"]["payload"] = "c" * 64
            else:
                r["settings"]["max_k"] = 10
            with self.assertRaises(ValueError):
                compare([base, self.write("other", r)])
        with self.assertRaises(ValueError):
            compare([base, base])
        with self.assertRaises(ValueError):
            compare([self.write("empty")])
        with self.assertRaises(ValueError):
            compare([self.write("short", report(runs=2))])
        with self.assertRaises(ValueError):
            compare([self.write("duplicate", report(runs=2), report(runs=2))])
        row = report()
        row["run"] = True
        with self.assertRaises(ValueError):
            compare([self.write("bool", row)])

    def test_http_contracts(self):
        flags = {
            "WireMessage": False,
            "UnfoldHeaders": False,
            "JSONContainers": True,
            "Base64JSON": False,
            "JSONSingleQuotes": False,
            "JSONBareKeys": False,
        }
        settings = {
            "mode": "shadow",
            "stage_bytes": 1024,
            "standard_bytes": 128,
            "record_reserve": True,
            "framing": flags,
        }
        check_http_settings(settings)
        check_http_settings({"mode": "http", "wire": True})
        for edits in (
            {"standard_bytes": 0},
            {"standard_bytes": 1025},
            {"mode": "semantic"},
            {"wire": True},
            {"record_reserve": 1},
            {"framing": []},
            {"framing": {"JSONContainers": True}},
            {"framing": dict(flags, JSONContainers=1)},
        ):
            with self.subTest(edits=edits), self.assertRaises(ValueError):
                check_http_settings(settings | edits)

    def test_interpretation_limits(self):
        settings = {
            "mode": "http-semantic",
            "min_k": 3,
            "max_k": 32,
            "field_edits": 512,
            "syntax_tokens": 4096,
        }
        check_http_settings(settings)
        check_http_settings({"mode": "http", "min_k": 2, "max_k": 2})
        for edits in (
            {"min_k": 33},
            {"min_k": True},
            {"mode": "shadow"},
            {"mode": "semantic", "field_edits": 0, "syntax_tokens": 0},
            {"field_edits": -1},
            {"field_edits": 1025},
            {"syntax_tokens": 65536},
            {"syntax_tokens": 20.5},
        ):
            with self.subTest(edits=edits), self.assertRaises(ValueError):
                check_http_settings(settings | edits)

    def test_optional_usage(self):
        row = report()
        row.update(
            cpu_ns=None, average_cpu_cores=None, complete_mbps_per_cpu_second=None
        )
        _, _, timed = sample(row)
        self.assertNotIn("cpu_ns_per_record", timed)
        row.update(cpu_ns=0, average_cpu_cores=0)
        _, _, timed = sample(row)
        self.assertEqual(timed["cpu_ns_per_record"], 0)
        row["complete_mbps_per_cpu_second"] = 0
        with self.assertRaises(ValueError):
            sample(row)

    def test_inconsistent_latency_and_coverage(self):
        row = report()
        row["peak_queue_depth"] = 0
        with self.assertRaises(ValueError):
            sample(row)
        for kind in ("service", "queue", "end_to_end"):
            row = report(2, 10**6)
            row["groups"]["bytes/1-128"][kind] = times(1000)
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                sample(row)
        row = report()
        row["groups"]["coverage/complete"]["complete_payload_bytes"] -= 1
        row["groups"]["coverage/incomplete"]["complete_payload_bytes"] += 1
        with self.assertRaises(ValueError):
            sample(row)
        row = report()
        row["groups"]["bytes/1-128"]["service"] = times(100)
        with self.assertRaises(ValueError):
            sample(row)
        for mask in ("", "0x1", "01", "-1", str(2**32)):
            row = report()
            row["incomplete_issue_masks"] = {mask: 1}
            with self.subTest(mask=mask), self.assertRaises(ValueError):
                sample(row)

    def test_bad_accounting(self):
        for k in (
            "complete_passes",
            "incomplete_reviews",
            "qps",
            "complete_input_mbps",
            "peak_queue_depth",
        ):
            r = report(2, 10**6)
            r[k] = 9
            with self.subTest(k=k), self.assertRaises(ValueError):
                sample(r)
        r = report()
        r["groups"]["coverage/incomplete"]["complete"] = 1
        with self.assertRaises(ValueError):
            sample(r)
        r = report()
        r["groups"].pop("bytes/1-128")
        with self.assertRaises(ValueError):
            sample(r)

    def test_first_schema(self):
        r = report()
        for key in ("incomplete_alerts", "incomplete_reviews", "incomplete_only"):
            del r[key]
        for group in list(r["groups"]):
            if group.startswith("coverage/"):
                del r["groups"][group]
        identity, _, _ = sample(r)
        self.assertNotIn("incomplete_only", identity["counts"])
