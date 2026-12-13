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
    "header_cache_lookups",
    "header_cache_hits",
    "header_reused_bytes",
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


def integer(value, key):
    if type(value) is not int or value < 0:
        raise ValueError(f"expected a nonnegative integer for {key}")
    return value


def number(value, key):
    if type(value) not in (int, float) or abs(value) > sys.float_info.max or not math.isfinite(value):
        raise ValueError(f"expected a finite number for {key}")
    return value


def cache_stats(r, n):
    settings = r["settings"]
    stats = {}
    payload = r.get("payload_bytes", 0)
    for name in ("user_agent", "header"):
        size = name + "_cache_entries"
        keys = (name + "_cache_lookups", name + "_cache_hits", name + "_reused_bytes")
        if size not in settings and not any(k in r for k in keys):
            continue
        capacity = integer(settings.get(size), size)
        if capacity > 4096:
            raise ValueError("invalid cache capacity")
        stats[name] = tuple(integer(r.get(k), k) for k in keys)
    if not stats:
        return
    ua = stats.get("user_agent", (0, 0, 0))
    total = stats.get("header", ua)
    # The browser-header cache also handles User-Agent, including repeated
    # and short values. Only the UA-only mode has at most one probe per row.
    if settings.get("header_cache_entries", 0):
        if settings.get("user_agent_cache_entries", 0):
            raise ValueError("conflicting cache modes")
        if total[0] * 8 > payload:
            raise ValueError("header probes exceed payload bytes")
        minimum = 8
    else:
        if total != ua or ua[0] > (n if settings.get("user_agent_cache_entries", 0) else 0):
            raise ValueError("invalid User-Agent-only cache totals")
        minimum = 24
    other = tuple(a - b for a, b in zip(total, ua))
    for lookups, hits, reused in (ua, other):
        if not 0 <= hits <= lookups or not minimum * hits <= reused <= 512 * hits:
            raise ValueError("inconsistent User-Agent or header cache statistics")
    if total[2] > payload:
        raise ValueError("User-Agent or header reuse exceeds payload bytes")


def check_summary(r, digest):
    if r.get("schema") not in ("secvec.coraza.v1", "secvec.http.bench.v2"):
        raise ValueError("unsupported performance schema")
    settings = r.get("settings")
    if not isinstance(settings, dict) or integer(settings.get("workers"), "workers") != 1:
        raise ValueError("expected one worker")
    if settings.get("profiling", False) is not False:
        raise ValueError("profiling runs cannot be used for timing comparisons")
    if r.get("input_sha256") != digest or settings.get("format", "framed") != "framed":
        raise ValueError("expected exact framed input")
    n = integer(r.get("requests"), "requests")
    gap = integer(r.get("incomplete"), "incomplete")
    size = integer(r.get("input_bytes"), "input_bytes")
    complete = integer(r.get("complete_input_bytes"), "complete_input_bytes")
    duration = number(r.get("seconds"), "seconds")
    if not (n > 0 and gap <= n and n - gap <= complete <= size - gap and duration > 0):
        raise ValueError("invalid row or byte coverage")
    if (not gap and complete != size) or (gap == n and complete):
        raise ValueError("inconsistent completed input bytes")
    rates = {
        "input_Mbit_per_second": size * 8 / 1e6,
        "complete_input_Mbit_per_second": complete * 8 / 1e6,
        "requests_per_second": n,
        "complete_requests_per_second": n - gap,
    }
    if "input_MB_per_second" in r:
        rates["input_MB_per_second"] = size / 1e6
    if r["schema"] == "secvec.http.bench.v2":
        payload = integer(r.get("payload_bytes"), "payload_bytes")
        done = integer(r.get("complete_payload_bytes"), "complete_payload_bytes")
        if done > payload or (not gap and done != payload) or (gap == n and done):
            raise ValueError("invalid completed payload bytes")
        rates.update(
            payload_Mbit_per_second=payload * 8 / 1e6,
            complete_payload_Mbit_per_second=done * 8 / 1e6,
        )
    else:
        if integer(r.get("entity_bytes_read"), "entity_bytes_read") > size:
            raise ValueError("invalid entity size")
        if any(
            k in r
            for k in (
                "payload_bytes",
                "complete_payload_bytes",
                "payload_Mbit_per_second",
                "complete_payload_Mbit_per_second",
            )
        ):
            raise ValueError("entity bytes are not effective payload bytes")
    for key, amount in rates.items():
        if not math.isclose(amount / duration, number(r.get(key), key), rel_tol=1e-9):
            raise ValueError(f"wrong denominator for {key}")
    quantiles = [integer(r.get(key), key) for key in NS]
    if quantiles != sorted(quantiles) or quantiles[-1] > duration * 1e9 + 1:
        raise ValueError("invalid latency quantiles")
    if integer(r.get("warmup_requests", 0), "warmup_requests") > n:
        raise ValueError("invalid warm-up size")
    for key in (
        "media_bytes",
        "protocol_bytes",
        "omitted_fields",
        "scored_reviews",
        "scored_profiles",
    ):
        if key in r:
            integer(r[key], key)
    if r.get("media_bytes", 0) > r.get("protocol_bytes", 0):
        raise ValueError("invalid media bytes")
    if any(type(r.get(k)) is not dict for k in ("by_label", "incomplete_reasons")):
        raise ValueError("missing summary counters")
    reasons = r["incomplete_reasons"]
    if any(integer(v, "incomplete_reasons") > gap for v in reasons.values()) or sum(reasons.values()) < gap:
        raise ValueError("invalid incomplete reasons")
    cache_stats(r, n)
    if r.get("process_cpu_ns") is not None:
        cpu = integer(r["process_cpu_ns"], "process_cpu_ns") / n
        if not math.isclose(
            cpu,
            number(r.get("cpu_ns_per_request", cpu), "cpu_ns_per_request"),
            rel_tol=1e-8,
        ):
            raise ValueError("CPU timing mismatch")
        r["cpu_ns_per_request"] = cpu
    for key in MEASURES:
        if r.get(key) is not None and number(r[key], key) < 0 and "delta" not in key:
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
        self.issues = Counter()
        self.review_bits = Counter()
        self.row_hashes = 0
        self.bound = "rows_sha256" in self.info
        fixed = (
            "schema",
            "settings",
            "versions",
            "issue_bits",
            "review_bits",
            "warmup_requests",
            "incomplete_reasons",
            "review_reasons",
            "by_label",
            "protocol_bytes",
            "media_bytes",
            "omitted_fields",
            "scored_reviews",
            "scored_profiles",
        )
        for n, r in enumerate(self.runs, 1):
            check_summary(r, digest)
            if "rows_sha256" in r and (not self.bound or r["rows_sha256"] != self.rows_digest):
                raise ValueError("row digest mismatch")
            if integer(r.get("run"), "run") != n or any(r.get(k) != self.info.get(k) for k in fixed):
                raise ValueError("mixed timing configurations or traversal order")
            if not self.reference or n == 1:
                self.ticks.append(array("Q"))
        declared = self.info["settings"].get("runs", len(self.runs))
        if integer(declared, "runs") != len(self.runs):
            raise ValueError("missing runs")

    def check(self, row, n, idx, y, raw):
        if any(type(row.get(k)) is not int for k in ("id", "y", "bytes")) or (
            row["id"],
            row["y"],
            row["bytes"],
        ) != (idx, y, len(raw)):
            raise ValueError(f"row mismatch at {n}")
        if "input_sha256" in row and row["input_sha256"] != sha(raw):
            raise ValueError(f"invalid row digest at {n}")
        self.row_hashes += int("input_sha256" in row)
        ticks = row.get("ns")
        ns = [ticks] if self.reference else ticks
        if (
            not isinstance(ns, list)
            or len(ns) != len(self.ticks)
            or any(type(t) is not int or not 0 <= t < 1 << 63 for t in ns)
        ):
            raise ValueError(f"invalid latency observation at {n}")
        for data, value in zip(self.ticks, ns, strict=True):
            data.append(value)
        validate(row, n)
        gap = row["incomplete"]
        mask = integer(row.get("issues"), "issues")
        if mask >= 1 << 32 or gap != bool(mask):
            raise ValueError("inconsistent coverage issues")
        while mask:
            self.issues[mask.bit_length() - 1] += 1
            mask ^= 1 << (mask.bit_length() - 1)
        if "review_bits" in self.info or "review_reasons" in row:
            mask = integer(row.get("review_reasons", 0), "review_reasons")
            if "review_bits" not in self.info or mask >= 1 << 16 or row["review"] != bool(mask):
                raise ValueError("inconsistent review mask")
            while mask:
                self.review_bits[mask.bit_length() - 1] += 1
                mask ^= 1 << (mask.bit_length() - 1)
        c = self.categories["attack" if y else "benign"]
        verdict = "pass"
        if self.reference:
            entity = integer(row.get("entity_bytes_read"), "entity_bytes_read")
            if entity > len(raw) or "payload_bytes" in row:
                raise ValueError("invalid reference entity bytes")
            interrupted = row.get("interrupted", False)
            c["interrupted"] += int(interrupted)
            c["incomplete"] += int(gap)
            if interrupted:
                verdict = (
                    "protocol_only"
                    if row.get("protocol_anomaly")
                    else ("policy_only" if row.get("policy_violation") else "rejected_other")
                )
        elif any(k not in row for k in ("payload_bytes", "k", "fields")) or "entity_bytes_read" in row:
            raise ValueError("invalid timing counters")
        c["alert" if row["alert"] else "review" if row["review"] else verdict] += 1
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
                            group,
                            {"min": value, "max": value, "count": 0, "total_ns": 0},
                        )
                        summary["count"] += 1
                        summary["total_ns"] += t
                        summary["min"] = min(summary["min"], value)
                        summary["max"] = max(summary["max"], value)
        if gap:
            self.hints[str(row["issues"])] += 1

    def check_labels(self, report):
        by_label = report["by_label"]
        if set(by_label) - {"benign", "attack", "unlabelled"}:
            raise ValueError("unrecognized timing label")
        for label in self.categories.keys() | by_label.keys():
            actual = self.categories[label]
            seen = by_label.get(label)
            if not isinstance(seen, dict) or not {"alert", "review"} <= seen.keys():
                raise ValueError("missing summary verdicts")
            allowed = {"alert", "review", "pass"}
            if self.reference:
                allowed.update(
                    (
                        "protocol_only",
                        "policy_only",
                        "rejected_other",
                        "interrupted",
                        "incomplete",
                    )
                )
            if set(seen) - allowed:
                raise ValueError("unrecognized verdict count")
            for key, value in seen.items():
                if integer(value, "by_label") != actual[key]:
                    raise ValueError("summary verdict mismatch")
        reviews = report.get("review_reasons", {})
        total = sum(c["review"] for c in self.categories.values())
        if not isinstance(reviews, dict) or any(
            integer(v, "review_reasons") > total for v in reviews.values()
        ):
            raise ValueError("invalid review reasons")

    def check_reasons(self, bits, counts, observed):
        names = self.info.get(bits)
        reported = self.info.get(counts)
        if counts not in self.info or not isinstance(reported, dict):
            raise ValueError("missing reason counts")
        if bits in self.info:
            if (
                not isinstance(names, list)
                or not names
                or any(not isinstance(s, str) or not s for s in names)
            ):
                raise ValueError("invalid coverage issue names")
            if len(names) != len(set(names)) or any(bit >= len(names) for bit in observed):
                raise ValueError("invalid coverage mask")
            if {names[i]: v for i, v in observed.items()} != reported:
                raise ValueError(f"{counts.replace('_', ' ')} disagree with rows")
        elif sorted(observed.values()) != sorted(reported.values()):
            # Historical secvec summaries did not publish a bit-to-name map.
            raise ValueError("incomplete reason counts disagree with rows")

    def results(self):
        n = self.counts["requests"]
        if not n or self.row_hashes not in (0, n):
            raise ValueError("missing observations or partial input digests")
        self.check_reasons("issue_bits", "incomplete_reasons", self.issues)
        if "review_bits" in self.info:
            self.check_reasons("review_bits", "review_reasons", self.review_bits)
        for i, obs in enumerate(self.runs):
            self.check_labels(obs)
            for key, groups in self.observed[i].items():
                reported = obs["latency_by_" + key]
                if not isinstance(reported, list) or any(
                    not isinstance(b, dict) or "min" not in b or any(type(n) is not int for n in b.values())
                    for b in reported
                ):
                    raise ValueError("invalid latency buckets")
                if len(reported) != len(groups) or {bucket(b["min"]): b for b in reported} != groups:
                    raise ValueError("summary latency buckets disagree with rows")
            if any(obs.get(k) != value for k, value in self.counts.items()):
                raise ValueError(f"summary count mismatch in run {i + 1}")
            if i < len(self.ticks):
                if sum(self.ticks[i]) > obs["seconds"] * 1e9 + 1:
                    raise ValueError("row timings exceed traversal time")
                if any(obs[k] != t for k, t in nearest(self.ticks[i]).items()):
                    raise ValueError(f"nearest rank mismatch in run {i + 1}")
        return {
            "revision": self.revision,
            "schema": self.info.get("schema"),
            "versions": self.info.get("versions"),
            "settings": self.info["settings"],
            "traversals": len(self.runs),
            "verified_row_traversals": len(self.ticks),
            "row_binding": "rows_sha256"
            if self.bound
            else "input_sha256"
            if self.row_hashes
            else "ordinal_id_label_size",
            "summary_sha256": self.summary_digest,
            "rows_sha256": self.rows_digest,
            "coverage": dict(self.counts),
            "issue_combinations": self.hints,
            "incomplete_reasons": self.info["incomplete_reasons"],
            "review_reasons": self.info.get("review_reasons"),
            "verified_issue_names": "issue_bits" in self.info,
            "verified_review_names": "review_bits" in self.info,
            "medians": {
                k: summarize([r[k] for r in self.runs])
                for k in MEASURES
                if all(r.get(k) is not None for r in self.runs)
            },
            "latency": {
                k: {
                    b: dict(
                        samples=len(ticks),
                        mean_ns=sum(ticks) / len(ticks),
                        **nearest(ticks),
                    )
                    for b, ticks in parts.items()
                }
                for k, parts in self.buckets.items()
            },
        }


def track_completion(counts, current, previous):
    if current["incomplete"]:
        state = "neither" if previous["incomplete"] else "previous_only"
    else:
        state = "current_only" if previous["incomplete"] else "both"
    counts[state + "_requests"] += 1
    counts[state + "_input_bytes"] += current["bytes"]


def platform(report):
    settings = report["settings"]
    versions = report.get("versions", {})
    if not isinstance(versions, dict) or any(not isinstance(v, str) for v in versions.values()):
        raise ValueError("invalid engine versions")
    if "goos" in settings or "goarch" in settings:
        if not all(isinstance(settings.get(k), str) and settings[k] for k in ("goos", "goarch")):
            raise ValueError("invalid Go platform")
        return settings["goos"] + "/" + settings["goarch"]
    host = versions.get("platform")
    if host is not None and (not isinstance(host, str) or not host):
        raise ValueError("invalid reference platform")
    return host


def paired_conditions(current, previous, completion):
    # Row order is checked against the same corpus. Different engines can
    # complete different subsets, even if their total byte counts agree.
    a, b = current.info, previous.info
    if len(current.runs) != len(previous.runs):
        raise ValueError("paired timings require identical traversal counts")
    for key in ("input_sha256", "requests", "input_bytes", "warmup_requests"):
        if a.get(key) != b.get(key):
            raise ValueError(f"paired timing mismatch for {key}")
    host, other = platform(a), platform(b)
    if host and other and host != other:
        raise ValueError("paired timings require the same platform")
    return {
        "workers": 1,
        "platform": host if host == other else None,
        "runs": len(current.runs),
        "requests": a["requests"],
        "input_bytes": a["input_bytes"],
        "warmup_requests": a.get("warmup_requests"),
        "same_completion_totals": all(a[k] == b[k] for k in ("incomplete", "complete_input_bytes")),
        "completed_by": dict(completion),
        "completion_scope": "each engine counts only its own fully inspected inputs, over the full traversal",
        "scope": "identical framed bytes and ordering; host conditions and engine policies require separate review",
    }


def snapshot(row):
    return {
        k: row[k]
        for k in (
            "ns",
            "fields",
            "k",
            "issues",
            "review_reasons",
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
    completion = Counter()
    for n, ((idx, y, _, raw), row, *prior) in enumerate(zip(*data, strict=True)):
        current.check(row, n, idx, y, raw)
        if paired:
            old = prior[0]
            other.check(old, n, idx, y, raw)
            track_completion(completion, row, old)
            a, b = snapshot(old), snapshot(row)
            if a != b:
                for key in a.keys() | b.keys():
                    if a.get(key) != b.get(key):
                        changed[key] += 1
                if changes:
                    changes.write(
                        dump(
                            {
                                "ordinal": n,
                                "id": idx,
                                "sha256": sha(raw),
                                "before": a,
                                "after": b,
                            }
                        )
                        + b"\n"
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
        result.update(
            previous=other.results(),
            changed=dict(changed),
            conditions=paired_conditions(current, other, completion),
        )
        first, last = result["previous"], result["current"]
        common = first["medians"].keys() & last["medians"].keys()
        result["ratio_current_to_previous"] = {
            key: last["medians"][key]["median"] / first["medians"][key]["median"]
            for key in common
            if first["medians"][key]["median"]
        }
        result["settings_changed"] = {
            k: {
                "previous": first["settings"].get(k),
                "current": last["settings"].get(k),
            }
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
