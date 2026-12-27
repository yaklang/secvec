import unittest
from pathlib import Path

from observe import summary, INVARIANTS, METRICS
from observe_overlay import inject, validate_passes, validate_stages, summarize_stages


class TestObserve(unittest.TestCase):
    def test_invariants(self):
        off = dict.fromkeys(INVARIANTS + METRICS, 10)
        off["Mode"] = "off"
        cpu = dict(off, Mode="cpu", TimeNs=15, RawMbps=8)
        pair = {"cpu": cpu, "off": off}
        both = summary([pair])
        self.assertEqual(both["off"]["RawMbps"], 10)
        self.assertEqual(both["PairedDeltaPctTimeNs"], 50)
        self.assertAlmostEqual(both["PairedDeltaPctRawMbps"], -20)
        for key in INVARIANTS:
            with self.assertRaises(ValueError):
                summary([{"off": off, "cpu": dict(cpu, **{key: 9})}])

    def test_timings(self):
        timing = dict(Calls=1, InputBytes=10, SelfNs=2, InclusiveNs=5)
        child = dict(timing, SelfNs=3, InclusiveNs=3)
        counts = {"raw.input": {"Bytes": 10}, "raw.remaining": {"Bytes": 4},
                  "raw.initial_native_committed": {"Bytes": 6}, "raw.native_continuation": {"Bytes": 3}}
        obs = dict(Timings={"detectInto": timing, "consume": child}, Counts=counts)
        validate_stages(obs)
        self.assertEqual(summarize_stages([obs, obs])["MedianTimings"]["consume"]["SelfNs"], 3)
        child["SelfNs"] = 2
        with self.assertRaises(ValueError):
            validate_stages(obs)
        child["SelfNs"] = 3
        counts["raw.native_continuation"]["Bytes"] = 9
        with self.assertRaises(ValueError):
            validate_stages(obs)

    def test_visits(self):
        wire = dict(Calls=2, SubmittedBytes=14, SearchedBytes=0, Repeats=1,
                    RepeatedBytes=7, RepeatedSearchedBytes=0, Unidentified=0)
        unknown = dict(wire, Calls=1, SubmittedBytes=7, Repeats=0,
                       RepeatedBytes=0, Unidentified=1)
        total = {k: wire[k] + unknown[k] for k in wire}
        visits = {"json.string": total, "json.string.wire": wire,
                  "json.string.unresolved": unknown}
        validate_passes({"Visits": visits})
        total["SubmittedBytes"] += 1
        with self.assertRaisesRegex(ValueError, "view totals"):
            validate_passes({"Visits": visits})
        total["SubmittedBytes"] -= 1
        unknown["Repeats"] = 1
        total["Repeats"] += 1
        with self.assertRaisesRegex(ValueError, "scratch identity"):
            validate_passes({"Visits": visits})

    def test_observe_bound_dictionaries(self):
        from observe_overlay import dictionary_visits
        root = Path(__file__).resolve().parents[2]
        text = dictionary_visits((root / "field_literals.go").read_text(encoding="utf8"))
        for family in ("markup", "endpoint", "archive"):
            self.assertIn(f'"literal.{family}."', text)
        for key in ("request", "projected", "independent"):
            self.assertEqual(text.count(f'svprobe.Add(probeName+"{key}"'), 1)

    def test_raw_frontier(self):
        sizes = {"input": 40, "initial_native_committed": 16, "native_from_zero": 2,
                 "native_continuation": 14, "native_committed": 32, "go_committed": 8}
        counts = {"raw." + k: {"Bytes": v} for k, v in sizes.items()}
        obs = {"Visits": {}, "Scan": {"Counts": counts}}
        validate_passes(obs)
        for name in counts:
            counts[name]["Bytes"] += 1
            with self.assertRaisesRegex(ValueError, "commits"):
                validate_passes(obs)
            counts[name]["Bytes"] -= 1

    def test_cookie_projection_accounting(self):
        counts = {"cookie.telemetry.request": dict(Calls=5, Bytes=40),
                  "cookie.telemetry.run": dict(Calls=2, Bytes=12),
                  "cookie.telemetry.pre": dict(Calls=7, Bytes=62),
                  "cookie.telemetry.reuse": dict(Calls=3, Bytes=28)}
        obs = {"Visits": {}, "Scan": {"Counts": counts}}
        validate_passes(obs)
        for key in ("Calls", "Bytes"):
            counts["cookie.telemetry.reuse"][key] += 1
            with self.assertRaisesRegex(ValueError, "cookie proof counts"):
                validate_passes(obs)
            counts["cookie.telemetry.reuse"][key] -= 1

    def test_literal_projection_accounting(self):
        for family in ("markup", "endpoint", "archive", "parameter", "other"):
            prefix = f"literal.{family}."
            counts = {prefix + "request": dict(Calls=5, Bytes=41),
                      prefix + "projected": dict(Calls=3, Bytes=33),
                      prefix + "independent": dict(Calls=2, Bytes=8),
                      prefix + "bound": dict(Calls=11, Bytes=87)}
            obs = {"Visits": {}, "Scan": {"Counts": counts}}
            validate_passes(obs)
            for key in ("Calls", "Bytes"):
                counts[prefix + "independent"][key] += 1
                with self.assertRaisesRegex(ValueError, family + " literal counts"):
                    validate_passes(obs)
                counts[prefix + "independent"][key] -= 1

    def test_require_unique_target(self):
        code = "func (w *Scanner) call(\n value []byte,\n) bool {\nreturn true\n}\n"
        self.assertIn("{\ncount()\nreturn true", inject(code, "call", "count()"))
        for src in (code * 2, ""):
            with self.assertRaises(ValueError):
                inject(src, "call", "count()")


if __name__ == "__main__":
    unittest.main()
