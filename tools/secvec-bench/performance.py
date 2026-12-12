"""Validate and compare single-worker secvec-http-bench and Coraza observations.

Run with -format framed and a private -rows FILE on both commands. The binary
corpus is identical in each traversal. Times are not treated as deterministic.
"""

import argparse
import math
import os
import sys
from array import array
from collections import Counter, defaultdict
from contextlib import ExitStack
from pathlib import Path
from statistics import median

from bench_metrics import bucket, validate
from corpus import dump, file_sha, frames, sha, stable
from score import publish, read_jsonl

NS = {"p50_ns": 500, "p95_ns": 950, "p99_ns": 990, "p999_ns": 999}
MEASURES = (
    *NS,
    "requests_per_second",
    "complete_requests_per_second",
    "input_Mbit_per_second",
    "complete_input_Mbit_per_second",
    "payload_Mbit_per_second",
    "complete_payload_Mbit_per_second",
    "user_agent_cache_lookups",
    "user_agent_cache_hits",
    "user_agent_reused_bytes",
    "go_allocs_per_request",
    "go_bytes_per_request",
    "cpu_ns_per_request",
    "process_cpu_ns",
    "worker_go_heap_bytes",
    "warmed_waf_go_heap_delta_bytes",
    "process_peak_rss_bytes",
    "load_ns",
    "initialization_ns",
    "warmup_ns",
)


def check_summary(r, digest):
    if r.get("schema") not in ("secvec.coraza.v1", "secvec.http.bench.v2"):
        raise ValueError("unsupported performance schema")
    if r.get("input_sha256") != digest or r["settings"].get("workers") != 1:
        raise ValueError("expected exact framed input and one worker")
    if r["settings"].get("format", "framed") != "framed":
        raise ValueError("framed rows required")
    n, duration = r["requests"], r["seconds"]
    if any(type(r[k]) is not int for k in ("requests", "incomplete", "input_bytes", "complete_input_bytes")):
        raise ValueError("integer counts required")
    if not (
        n > 0
        and 0 <= r["incomplete"] <= n
        and 0 <= r["complete_input_bytes"] <= r["input_bytes"]
        and duration > 0
        and math.isfinite(duration)
    ):
        raise ValueError("invalid row or byte coverage")
    rates = {
        "input_Mbit_per_second": r["input_bytes"] * 8 / 1e6,
        "complete_input_Mbit_per_second": r["complete_input_bytes"] * 8 / 1e6,
        "requests_per_second": n,
        "complete_requests_per_second": n - r["incomplete"],
    }
    for key in ("payload", "complete_payload"):
        if key + "_bytes" in r:
            rates[key + "_Mbit_per_second"] = r[key + "_bytes"] * 8 / 1e6
    for key, amount in rates.items():
        if not math.isclose(amount / duration, r[key], rel_tol=1e-9):
            raise ValueError(f"wrong denominator for {key}")
    entries = r["settings"].get("user_agent_cache_entries")
    counters = ("user_agent_cache_lookups", "user_agent_cache_hits", "user_agent_reused_bytes")
    if entries is not None or any(k in r for k in counters):
        if type(entries) is not int or any(type(r.get(k)) is not int for k in counters):
            raise ValueError("missing or invalid User-Agent cache settings or counts")
        lookups, hits, reused = (r[k] for k in counters)
        if not (
            0 <= entries <= 4096
            and 0 <= hits <= lookups <= (n if entries else 0)
            and hits * 24 <= reused <= min(hits * 512, r.get("payload_bytes", 0))
        ):
            raise ValueError("inconsistent User-Agent cache statistics")
    if r.get("process_cpu_ns") is not None:
        cpu = r["process_cpu_ns"] / n
        if not math.isclose(cpu, r.get("cpu_ns_per_request", cpu), rel_tol=1e-8):
            raise ValueError("CPU timing mismatch")
        r["cpu_ns_per_request"] = cpu
    if any(
        not math.isfinite(r[k]) or r[k] < 0 and "delta" not in k for k in MEASURES if r.get(k) is not None
    ):
        raise ValueError("invalid perf metric")


def nearest(timings):
    values = sorted(timings)
    return {k: values[(len(values) * permille - 1) // 1000] for k, permille in NS.items()}


def summarize(values):
    return {"median": median(values), "min": min(values), "max": max(values)}


class Run:
    def __init__(self, summary, rows, revision, digest):
        self.runs = list(read_jsonl(summary))
        if not self.runs:
            raise ValueError("empty observation")
        self.info = self.runs[0]
        self.revision = revision
        self.summary_digest = file_sha(summary)
        self.rows_digest = file_sha(rows)
        self.ticks = []
        self.counts = Counter()
        self.buckets = defaultdict(lambda: defaultdict(lambda: array("Q")))
        self.hints = Counter()
        self.categories = defaultdict(Counter)
        self.observed = defaultdict(lambda: defaultdict(dict))
        self.reference = self.info.get("schema") == "secvec.coraza.v1"
        if self.info.get("rows_sha256", self.rows_digest) != self.rows_digest:
            raise ValueError("row digest mismatch")
        for n, r in enumerate(self.runs):
            check_summary(r, digest)
            if r["run"] != n + 1 or any(
                r.get(k) != self.info.get(k) for k in ("schema", "settings", "versions")
            ):
                raise ValueError("mixed timing configurations or traversal order")
            if not self.reference or n == 0:
                self.ticks.append(array("Q"))
        if self.info["settings"].get("runs", len(self.runs)) != len(self.runs):
            raise ValueError("missing runs")

    def check(self, row, n, idx, y, raw):
        if any(type(row[k]) is not int for k in ("id", "y", "bytes")) or (
            row["id"],
            row["y"],
            row["bytes"],
        ) != (idx, y, len(raw)):
            raise ValueError(f"row mismatch at {n}")
        if "input_sha256" in row and row["input_sha256"] != sha(raw):
            raise ValueError(f"invalid row digest at {n}")
        ns = [row["ns"]] if self.reference else row["ns"]
        if (
            not isinstance(ns, list)
            or len(ns) != len(self.ticks)
            or any(type(t) is not int or t < 0 for t in ns)
        ):
            raise ValueError(f"invalid latency observation at {n}")
        for data, value in zip(self.ticks, ns, strict=True):
            data.append(value)
        gap = row["incomplete"]
        validate(row, n)
        if not self.reference and any(k not in row for k in ("payload_bytes", "k", "fields", "issues")):
            raise ValueError("missing timing counters")
        verdict = "alert" if row["alert"] else "review" if row["review"] else "other"
        self.categories["attack" if y else "benign"][verdict] += 1
        self.counts["requests"] += 1
        self.counts["input_bytes"] += len(raw)
        self.counts["incomplete"] += int(gap)
        self.counts["complete_input_bytes"] += 0 if gap else len(raw)
        if "payload_bytes" in row:
            self.counts["payload_bytes"] += row["payload_bytes"]
            self.counts["complete_payload_bytes"] += 0 if gap else row["payload_bytes"]
        if "entity_bytes_read" in row:
            self.counts["entity_bytes_read"] += row["entity_bytes_read"]
        for key in ("bytes", "fields", "k"):
            if key in row:
                value = row[key]
                group = bucket(value)
                self.buckets[key][group].extend(ns)
                for i, t in enumerate(ns):
                    if "latency_by_" + key in self.runs[i]:
                        summary = self.observed[i][key].setdefault(
                            group, {"min": value, "max": value, "count": 0, "total_ns": 0}
                        )
                        summary["count"] += 1
                        summary["total_ns"] += t
                        summary["min"] = min(summary["min"], value)
                        summary["max"] = max(summary["max"], value)
        if gap:
            self.hints[str(row["issues"])] += 1

    def results(self):
        if not self.counts["requests"]:
            raise ValueError("no observations")
        for i, obs in enumerate(self.runs):
            for label, c in self.categories.items():
                seen = obs["by_label"][label]
                if c["alert"] != seen["alert"] or c["review"] != seen["review"]:
                    raise ValueError("summary verdict mismatch")
            for key, groups in self.observed[i].items():
                reported = obs["latency_by_" + key]
                if len(reported) != len(groups) or any(groups.get(bucket(b["min"])) != b for b in reported):
                    raise ValueError("summary latency buckets disagree with rows")
            if any(obs[k] != n for k, n in self.counts.items()):
                raise ValueError(f"summary count mismatch in run {i + 1}")
            if i < len(self.ticks) and any(obs[k] != t for k, t in nearest(self.ticks[i]).items()):
                raise ValueError(f"nearest rank mismatch in run {i + 1}")
        return {
            "revision": self.revision,
            "schema": self.info.get("schema"),
            "versions": self.info.get("versions"),
            "settings": self.info["settings"],
            "traversals": len(self.runs),
            "verified_row_traversals": len(self.ticks),
            "summary_sha256": self.summary_digest,
            "rows_sha256": self.rows_digest,
            "coverage": dict(self.counts),
            "issue_combinations": self.hints,
            "incomplete_reasons": self.info["incomplete_reasons"],
            "medians": {
                k: summarize([r[k] for r in self.runs])
                for k in MEASURES
                if all(r.get(k) is not None for r in self.runs)
            },
            "latency": {
                k: {
                    b: dict(samples=len(ticks), mean_ns=sum(ticks) / len(ticks), **nearest(ticks))
                    for b, ticks in parts.items()
                }
                for k, parts in self.buckets.items()
            },
        }


def snapshot(row):
    return {
        k: row[k]
        for k in (
            "ns",
            "fields",
            "k",
            "issues",
            "incomplete",
            "review",
            "alert",
            "payload_bytes",
            "interrupted",
        )
        if k in row
    }


def compare(args, changes):
    digest = file_sha(args.framed)
    data = [frames(args.framed), read_jsonl(args.rows)]
    current = Run(args.summary, args.rows, args.revision, digest)
    paired = any((args.previous_rows, args.previous_revision, args.previous_summary, args.diff))
    if paired:
        if not all((args.previous_rows, args.previous_summary, args.previous_revision)):
            raise ValueError("provide previous rows, summary and revision for comparisons")
        other = Run(args.previous_summary, args.previous_rows, args.previous_revision, digest)
        data.append(read_jsonl(args.previous_rows))
    changed = Counter()
    for n, ((idx, y, _, raw), row, *prior) in enumerate(zip(*data, strict=True)):
        current.check(row, n, idx, y, raw)
        if paired:
            old = prior[0]
            other.check(old, n, idx, y, raw)
            a, b = snapshot(old), snapshot(row)
            if a != b:
                for key in a.keys() | b.keys():
                    if a.get(key) != b.get(key):
                        changed[key] += 1
                if changes:
                    changes.write(
                        dump({"ordinal": n, "id": idx, "sha256": sha(raw), "before": a, "after": b}) + b"\n"
                    )
    result = {
        "schema": "secvec.performance.v1",
        "benchmark": "B11",
        "input_sha256": digest,
        "tool_sha256": stable(
            {
                p: file_sha(Path(__file__).with_name(p))
                for p in ("performance.py", "corpus.py", "score.py", "bench_metrics.py")
            }
        ),
        "current": current.results(),
        "rules": {
            "throughput": "decimal Mbps over full interval",
            "quantile": "nearest rank, integer nanoseconds",
            "medians": "one value per full traversal; per-bucket quantiles pool verified row observations",
            "memory": "process peak and Go worker estimates are separate",
            "latency": "includes parsing and inference; excludes loading, warm-up and JSON output",
        },
    }
    if paired:
        result.update(previous=other.results(), changed=dict(changed))
        first, last = result["previous"], result["current"]
        common = first["medians"].keys() & last["medians"].keys()
        result["ratio_current_to_previous"] = {
            key: last["medians"][key]["median"] / first["medians"][key]["median"]
            for key in common
            if first["medians"][key]["median"]
        }
        result["settings_changed"] = {
            k: {"previous": first["settings"].get(k), "current": last["settings"].get(k)}
            for k in first["settings"].keys() | last["settings"].keys()
            if first["settings"].get(k) != last["settings"].get(k)
        }
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--framed", type=Path, required=True)
    p.add_argument("--summary", type=Path, required=True)
    p.add_argument("--rows", type=Path, required=True)
    p.add_argument("--revision", required=True)
    p.add_argument("--previous-summary", type=Path)
    p.add_argument("--previous-rows", type=Path)
    p.add_argument("--previous-revision")
    p.add_argument("--diff", type=Path)
    p.add_argument("--out", type=Path)
    args = p.parse_args()
    os.umask(0o077)
    with ExitStack() as stack:
        out = stack.enter_context(publish(args.out)) if args.out else sys.stdout.buffer
        delta = stack.enter_context(publish(args.diff)) if args.diff else None
        out.write(dump(compare(args, delta)) + b"\n")


if __name__ == "__main__":
    main()
