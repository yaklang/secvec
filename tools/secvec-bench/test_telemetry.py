import json
import tempfile
import unittest
from pathlib import Path

import telemetry as m


def sample(n=20, worker=0, interval=1, alerts=0):
    q = dict.fromkeys(m.COUNTS, 0)
    q.update(dict.fromkeys(m.DIGESTS, "a" * 64))
    q.update(dict.fromkeys(m.SCOPE, "b" * 32))
    q.update(
        schema=m.SCHEMA,
        worker=worker,
        interval=interval,
        count=n,
        intervention=alerts,
        clusters=[],
    )
    q["hist"] = {k: [n] + [0] * (v - 1) for k, v in m.HIST.items()}
    if alerts:
        key = dict.fromkeys(m.LIMITS, 0)
        key.update(decision=1, action=2, count=alerts)
        q["hist"]["decision"] = [n - alerts, alerts, 0, 0, 0]
        q["hist"]["action"] = [0, n - alerts, alerts, 0, 0]
        if alerts >= 5:
            q["clusters"].append(key)
        else:
            q["small"] = alerts
    return q


class TestTelemetry(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)

    def write(self, name, *rows):
        p = self.base / name
        p.write_text("".join(json.dumps(q) + "\n" for q in rows), encoding="utf-8")
        return p

    def test_exposure(self):
        a = self.write("a", sample(101), sample(0, worker=1))
        b = self.write("b", sample(15, interval=2, alerts=7), sample(15, 1, 2, 3))
        r = m.compare(a, b)
        self.assertIsNone(r["previous"]["rates"]["would_block_among_observed"])
        self.assertEqual(r["current"]["rates"]["alert"], 1 / 3)
        self.assertEqual(r["previously_unreported_observations"], 7)
        self.assertTrue(r["censored"])
        self.assertFalse(r["paired"])
        self.assertGreater(r["jensen_shannon_distance"]["decision"], 0)
        dest = self.base / "new.json"
        args = [str(b), "--previous", str(a), "--out", str(dest)]
        m.main(args)
        self.assertEqual(json.loads(dest.read_bytes())["current"], r["current"])
        with self.assertRaises(FileExistsError):
            m.main(args)
        self.assertEqual(dest.stat().st_mode & 0o077, 0)

    def test_distance(self):
        self.assertEqual(m.distance([1, 2, 3], [2, 4, 6]), 0)
        self.assertEqual(m.distance([7, 0], [0, 5]), 1)
        self.assertIsNone(m.distance([7, 0], [0, 0]))
        a = self.write("a", sample())
        b = self.write("b", sample() | {"model_sha256": "c" * 64})
        self.assertEqual(m.compare(a, b)["version_changes"], ["model_sha256"])
        with self.assertRaises(ValueError):
            m.compare(a, a)
        b = self.write("c", sample(interval=2) | {"route_group": "c" * 32})
        with self.assertRaises(ValueError):
            m.compare(a, b)

    def test_bad_windows(self):
        a = sample()
        for change in [
            {"extra": "private data"},
            {"model_sha256": "x" * 64},
            {"worker": True},
            {"invalid": 1},
            {"count": 19},
            {"overflow": 3},
            {"unknown": False},
            {"hist": a["hist"] | {"action": [0, 0, 0, 1, 19]}},
            {"hist": a["hist"] | {"request_score": [20]}},
        ]:
            with self.assertRaises(ValueError):
                m.validate(a | change)
        bad = sample(alerts=6)
        bad["clusters"][0]["raw"] = "private data"
        with self.assertRaises(ValueError):
            m.validate(bad)
        bad = sample(alerts=6)
        bad["clusters"][0]["decision"] = 4
        with self.assertRaises(ValueError):
            m.validate(bad)
        for b in [a, a | {"worker": 1, "engine_sha256": "c" * 64}]:
            with self.assertRaises(ValueError):
                m.merge(self.write("a", a, b))
        p = self.base / "broken"
        p.write_bytes(b'{"count":5,"count":6}\n')
        with self.assertRaises(ValueError):
            m.merge(p)

    def test_count_conservation(self):
        large = sample(400, alerts=340)
        small = sample(5, worker=1, alerts=5)
        r, c = m.merge(self.write("s", large, small))
        self.assertEqual(sum(c.values()), 345)
        self.assertEqual(r["detection"]["pass"], 60)
        self.assertEqual(r["rates"]["alert"], 345 / 405)

    def test_admission_and_missing_exposures(self):
        q = sample(12)
        q.update(intervention=5, incomplete=5, small=5)
        h = q["hist"]
        h.update(
            decision=[7, 0, 0, 0, 5],
            action=[0, 7, 0, 5, 0],
            failure=[7, 1, 1, 1, 1, 1, 0, 0, 0],
        )
        r, _ = m.merge(self.write("failures", q))
        self.assertEqual(r["failures"]["deadline"], 1)
        self.assertEqual(r["rates"]["ALLOW"], 7 / 12)
        for k, v in [
            ("decision", [8, 0, 0, 0, 4]),
            ("failure", [7, 0, 0, 0, 0, 0, 0, 0, 5]),
            ("action", [0, 8, 0, 4, 0]),
        ]:
            with self.assertRaises(ValueError):
                m.validate(q | {"hist": h | {k: v}})
        bogus = sample(alerts=5)
        bogus["hist"]["action"] = [0, 15, 0, 0, 5]
        bogus["clusters"][0].update(action=4, basis=1, behavior=1, location=1)
        with self.assertRaises(ValueError):
            m.validate(bogus)

    def test_prompt_directive_and_bulk_busy_bounds(self):
        directive = sample(20, alerts=6)
        directive["clusters"][0].update(
            family=9, behavior=9, basis=8, location=5, role=3
        )
        m.validate(directive)
        for fam, beh in ((10, 10), (11, 11), (12, 12), (13, 13), (0, 14), (12, 15)):
            v035 = sample(20, alerts=6)
            v035["clusters"][0].update(
                family=fam, behavior=beh, basis=0, location=3, role=3
            )
            m.validate(v035)
        bad_beh = sample(20, alerts=6)
        bad_beh["clusters"][0].update(family=10, behavior=16, basis=0)
        with self.assertRaises(ValueError):
            m.validate(bad_beh)
        bad_basis = sample(20, alerts=6)
        bad_basis["clusters"][0].update(family=9, behavior=9, basis=9)
        with self.assertRaises(ValueError):
            m.validate(bad_basis)

        busy = sample(20)
        busy.update(intervention=6, incomplete=6)
        busy["hist"]["decision"] = [14, 0, 6, 0, 0]
        busy["hist"]["action"] = [0, 14, 0, 6, 0]
        cell = dict.fromkeys(m.LIMITS, 0)
        cell.update(
            decision=2,
            action=3,
            status=9,
            review=5,
            issues=(1 << 12) | (1 << 20),
            reasons=10,
            count=6,
        )
        busy["clusters"].append(cell)
        m.validate(busy)
        bad_issue = json.loads(json.dumps(busy))
        bad_issue["clusters"][0]["issues"] = 1 << 21
        with self.assertRaises(ValueError):
            m.validate(bad_issue)
