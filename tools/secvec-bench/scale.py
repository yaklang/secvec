"""Compare one pinned secvec-scale-bench configuration at several concurrency and arrival rates."""

import argparse
import math
import re
from collections import defaultdict
from pathlib import Path
from statistics import median

from corpus import dump, file_sha
from performance import integer, number
from score import publish, read_jsonl

COUNTS = [
    "records",
    "input_bytes",
    "complete_input_bytes",
    "payload_bytes",
    "complete_payload_bytes",
    "fields",
    "selected",
    "segments",
    "rank_available",
    "rank_bound",
    "scored_values",
    "unavailable_values",
    "scalar_values",
    "identifiers",
    "alerts",
    "reviews",
    "protocol_anomalies",
    "policy_violations",
    "complete_passes",
    "incomplete",
    "would_block",
    "advice_review",
]
INCOMPLETE = ("incomplete_alerts", "incomplete_reviews", "incomplete_only")
TIMINGS = [
    "elapsed_ns",
    "qps",
    "complete_qps",
    "input_mbps",
    "complete_input_mbps",
    "payload_mbps",
    "complete_payload_mbps",
    "complete_mbps_per_worker",
    "elapsed_ns_per_record",
    "go_allocs_per_record",
    "go_bytes_per_record",
    "go_allocated_bytes_per_second",
    "gc_cycles",
    "gc_pause_ns",
    "start_heap_bytes",
    "end_heap_bytes",
    "estimated_retained_bytes_per_worker",
]
OPTIONAL = (
    "ns_per_input_byte",
    "cpu_ns",
    "average_cpu_cores",
    "peak_rss_bytes",
    "complete_mbps_per_cpu_second",
)
QUANTILES = ("p50_ns", "p95_ns", "p99_ns", "p999_ns", "max_ns")


def check(actual, expected, name):
    if not math.isclose(actual, expected, abs_tol=1e-6, rel_tol=1e-9):
        raise ValueError(f"inconsistent {name}")


def distribution(row, key):
    values = row[key]
    ordered = [integer(values[k], k) for k in QUANTILES]
    mean = number(values["mean_ns"], "mean_ns")
    if sorted(ordered) != ordered or not 0 <= mean <= ordered[-1]:
        raise ValueError(f"invalid distribution for {key}")
    return {k: values[k] for k in (*QUANTILES, "mean_ns")}


def scheduled(row, timed):
    for key in ("queue", "end_to_end"):
        timed[key] = distribution(row, key)
    check(
        timed["end_to_end"]["mean_ns"],
        timed["service"]["mean_ns"] + timed["queue"]["mean_ns"],
        "latency",
    )
    if any(
        timed["end_to_end"][k] < max(timed["queue"][k], timed["service"][k])
        for k in QUANTILES
    ):
        raise ValueError("end-to-end quantile below a component")


def partitions(row, counts, timed):
    # Each partition must cover the entire input. Partitions overlap one another.
    mode = row["settings"]["mode"]
    required = {"bytes"}
    if mode in ("payload", "payload-pooled"):
        required.add("payload")
    elif mode == "semantic":
        required.update(("semantic", "terminal"))
    elif mode in ("http", "shadow", "http-semantic"):
        required.update(("fields", "media"))
    else:
        raise ValueError("unknown measurement mode")
    totals = {
        "records": counts["records"],
        "bytes": counts["input_bytes"],
        "fields": counts["fields"],
        "complete": counts["records"] - counts["incomplete"],
    }
    # Early v1 binaries have service times and four counters per group.
    if any(k in row for k in INCOMPLETE):
        required.add("coverage")
        counts.update({k: integer(row[k], k) for k in INCOMPLETE})
        if sum(counts[k] for k in INCOMPLETE) != counts["incomplete"]:
            raise ValueError("incomplete outcomes do not reconcile")
        if (
            sum(
                counts[k]
                for k in ("complete_passes", "alerts", "reviews", "incomplete_only")
            )
            != counts["records"]
        ):
            raise ValueError("outcomes do not reconcile")
        totals.update(
            {
                k: counts[k]
                for k in (
                    "alerts",
                    "reviews",
                    "selected",
                    "payload_bytes",
                    "complete_input_bytes",
                    "complete_payload_bytes",
                )
            }
        )
    seen = {}
    sums = defaultdict(float)
    population = {}
    durations = {}
    for key, group in row["groups"].items():
        prefix, _, label = key.partition("/")
        if prefix not in required or not label:
            raise ValueError("unexpected group")
        histogram = seen.setdefault(prefix, dict.fromkeys(totals, 0))
        values = {k: integer(group[k], k) for k in totals}
        n = values["records"]
        done = values["complete"]
        if not n or done > n or values.get("alerts", 0) + values.get("reviews", 0) > n:
            raise ValueError("invalid group size")
        if "coverage" in required:
            for field, total in (
                ("complete_input_bytes", "bytes"),
                ("complete_payload_bytes", "payload_bytes"),
            ):
                if (
                    values[field] > values[total]
                    or (not done and values[field])
                    or (done == n and values[field] != values[total])
                ):
                    raise ValueError("invalid complete byte count in group")
        if prefix == "coverage":
            if label == "incomplete":
                if done or any(
                    values[k] != counts["incomplete_" + k]
                    for k in ("alerts", "reviews")
                ):
                    raise ValueError("incorrect incomplete group")
            elif label != "complete" or n != done:
                raise ValueError("incorrect coverage group")
        for k in totals:
            histogram[k] += values[k]
        population[key] = values
        durations[key] = {"service": distribution(group, "service")}
        if "queue" in timed and "coverage" in required:
            scheduled(group, durations[key])
        elif "queue" in group or "end_to_end" in group:
            raise ValueError("unexpected group latency")
        for metric, dist in durations[key].items():
            sums[prefix, metric] += n * dist["mean_ns"]
    if set(seen) != required or any(v != totals for v in seen.values()):
        raise ValueError("group totals do not reconcile")
    for (_, metric), total in sums.items():
        check(total / counts["records"], timed[metric]["mean_ns"], metric)
    timed["groups"] = durations
    return population


def check_http_settings(settings):
    # Compare like-for-like coverage. Python considers 1 and True equal, but
    # Go's flags distinguish integer limits from framing contracts.
    for key in ("capture_complete", "wire", "record_reserve"):
        if key in settings and type(settings[key]) is not bool:
            raise ValueError(f"invalid {key} flag")
    standard = integer(settings.get("standard_bytes", 0), "standard_bytes")
    minimum = integer(settings.get("min_k", 0), "min_k")
    if minimum > integer(settings.get("max_k", 0), "max_k"):
        raise ValueError("HTTP selection floor exceeds its cap")
    edits = integer(settings.get("field_edits", 0), "field_edits")
    tokens = integer(settings.get("syntax_tokens", 0), "syntax_tokens")
    if (
        edits > 1024
        or tokens > 65535
        or ((edits or tokens) and settings["mode"] != "http-semantic")
    ):
        raise ValueError("invalid HTTP interpretation limits")
    if standard > integer(settings.get("stage_bytes", 0), "stage_bytes") or (
        settings.get("record_reserve") and not standard
    ):
        raise ValueError("invalid HTTP byte reserve")
    if settings["mode"] not in ("http", "shadow", "http-semantic") and (
        settings.get("capture_complete")
        or settings.get("wire")
        or "framing" in settings
        or standard
        or minimum
    ):
        raise ValueError("HTTP options on payload input")
    if "framing" in settings:
        flags = settings["framing"]
        if (
            not isinstance(flags, dict)
            or set(flags)
            != {
                "WireMessage",
                "UnfoldHeaders",
                "JSONContainers",
                "Base64JSON",
                "JSONSingleQuotes",
                "JSONBareKeys",
            }
            or any(type(value) is not bool for value in flags.values())
            or flags["WireMessage"] != settings.get("wire", False)
        ):
            raise ValueError("invalid HTTP framing contract")


def sample(row):
    if row["schema"] != "secvec.scale.v1":
        raise ValueError("unknown benchmark schema")
    if not isinstance(row["settings"], dict) or "mode" not in row["settings"]:
        raise ValueError("invalid benchmark settings")
    settings = row["settings"].copy()
    check_http_settings(settings)
    workers = integer(settings.pop("workers"), "workers")
    rate = integer(settings.pop("arrival_per_second"), "arrival_per_second")
    runs = integer(settings.pop("runs"), "runs")
    if (
        not runs
        or not 1 <= workers <= 256
        or workers != integer(row["gomaxprocs"], "gomaxprocs")
        or rate > 10**9
        or not 1 <= integer(settings["batch"], "batch") <= 1 << 20
        or (rate and settings["batch"] != 1)
    ):
        raise ValueError("inconsistent worker or arrival settings")
    identity = {
        k: row[k]
        for k in (
            "os",
            "arch",
            "go",
            "cgo",
            "input_sha256",
            "reference_sha256",
            "engine_sha256",
        )
    }
    models = row["models_sha256"]
    if not models or not all(
        re.fullmatch("[a-f0-9]{64}", h)
        for h in (
            identity["input_sha256"],
            identity["reference_sha256"],
            identity["engine_sha256"],
            *models.values(),
        )
    ):
        raise ValueError("missing or invalid benchmark digest")
    counts = {k: integer(row[k], k) for k in COUNTS}
    n = counts["records"]
    done = n - counts["incomplete"]
    ns = integer(row["elapsed_ns"], "elapsed_ns")
    if (
        not n
        or not ns
        or done < 0
        or counts["alerts"] + counts["reviews"] > n
        or counts["complete_passes"] > done
        or not done
        <= counts["complete_passes"] + counts["alerts"] + counts["reviews"]
        <= n
    ):
        raise ValueError("invalid sample size or elapsed time")
    issues = row.get("incomplete_issue_masks", {})
    if sum(integer(v, "issues") for v in issues.values()) != counts[
        "incomplete"
    ] or any(
        not v or not re.fullmatch(r"0|[1-9][0-9]{0,9}", k) or int(k) >= 2**32
        for k, v in issues.items()
    ):
        raise ValueError("incomplete issue masks do not reconcile")
    values = {k: number(row[k], k) for k in TIMINGS}
    values.update({k: number(row[k], k) for k in OPTIONAL if row[k] is not None})
    if min(values.values()) < 0:
        raise ValueError("negative timing or memory measure")
    for prefix in ("input", "payload"):
        if counts["complete_" + prefix + "_bytes"] > counts[prefix + "_bytes"]:
            raise ValueError("complete byte count exceeds total")
        for label in (prefix, "complete_" + prefix):
            check(values[label + "_mbps"], counts[label + "_bytes"] * 8000 / ns, label)
    check(values["qps"], n * 1e9 / ns, "qps")
    check(values["complete_qps"], done * 1e9 / ns, "complete_qps")
    check(
        values["complete_mbps_per_worker"],
        values["complete_input_mbps"] / workers,
        "worker efficiency",
    )
    check(values["elapsed_ns_per_record"], ns / n, "elapsed time")
    check(
        values["go_allocated_bytes_per_second"],
        values["go_bytes_per_record"] * values["qps"],
        "Go allocation rate",
    )
    if ("cpu_ns" in values) != ("average_cpu_cores" in values) or bool(
        values.get("cpu_ns")
    ) != ("complete_mbps_per_cpu_second" in values):
        raise ValueError("inconsistent CPU counters")
    if "cpu_ns" in values:
        check(values["average_cpu_cores"], values["cpu_ns"] / ns, "CPU usage")
        values["cpu_ns_per_record"] = values["cpu_ns"] / n
        if values["cpu_ns"]:
            check(
                values["complete_mbps_per_cpu_second"],
                values["complete_input_mbps"] / values["average_cpu_cores"],
                "CPU efficiency",
            )
    if bool(counts["input_bytes"]) != ("ns_per_input_byte" in values):
        raise ValueError("inconsistent per-byte timing")
    if counts["input_bytes"]:
        check(
            values["ns_per_input_byte"],
            ns / counts["input_bytes"],
            "elapsed time per byte",
        )
    values["service"] = distribution(row, "service")
    if rate:
        scheduled(row, values)
        for k in ("first_quarter_queue", "last_quarter_queue"):
            values[k] = distribution(row, k)
        depth = number(row["average_queue_depth"], "average_queue_depth")
        check(depth, values["queue"]["mean_ns"] * n / ns, "average queue depth")
        if "peak_queue_depth" in row:
            peak = integer(row["peak_queue_depth"], "peak_queue_depth")
            if not depth - 1e-6 <= peak <= n:
                raise ValueError("inconsistent peak queue depth")
            values["peak_queue_depth"] = peak
        drain = ns - (n - 1) * 10**9 // rate
        if drain != integer(
            row.get("after_last_arrival_ns", 0), "after_last_arrival_ns"
        ):
            raise ValueError("inconsistent drain time")
        values.update(
            average_queue_depth=depth,
            after_last_arrival_ns=drain,
            queue_growth_ns=values["last_quarter_queue"]["mean_ns"]
            - values["first_quarter_queue"]["mean_ns"],
        )
    else:
        values["end_to_end"] = distribution(row, "end_to_end")
        if values["service"] != values["end_to_end"] or any(
            k in row
            for k in (
                "queue",
                "first_quarter_queue",
                "last_quarter_queue",
                "average_queue_depth",
                "peak_queue_depth",
                "after_last_arrival_ns",
            )
        ):
            raise ValueError("unexpected queuing in saturation measurement")
    identity["groups"] = partitions(row, counts, values)
    identity.update(
        models_sha256=models,
        settings=settings,
        counts=counts,
        incomplete_issue_masks=issues,
    )
    return identity, (workers, rate, runs), values


def summarize(rows):
    # Report a range of run percentiles. The raw samples are not available for pooled quantiles.
    result = {}
    for key in sorted(set().union(*(v.keys() for v in rows))):
        data = [r[key] for r in rows if key in r]
        if isinstance(data[0], dict):
            result[key] = summarize(data)
        else:
            result[key] = {
                "n": len(data),
                "median": median(data),
                "min": min(data),
                "max": max(data),
            }
    return result


def compare(paths):
    fixed = None
    samples = defaultdict(list)
    digests = set()
    for path in paths:
        digest = file_sha(path)
        if digest in digests:
            raise ValueError("duplicate measurement file")
        digests.add(digest)
        setting = None
        n = 0
        for n, row in enumerate(read_jsonl(path), 1):
            identity, trial, data = sample(row)
            if fixed is None:
                fixed = identity
            if identity != fixed:
                raise ValueError(
                    "different inputs, models, build, settings or serial results"
                )
            if (setting and setting != trial) or integer(row["run"], "run") != n:
                raise ValueError("one ordered benchmark invocation required per file")
            setting = trial
            samples[trial[:2]].append(data)
        if not setting or n != setting[2]:
            raise ValueError("empty or truncated measurement file")
        if file_sha(path) != digest:
            raise ValueError("measurement file changed while reading")
    if not fixed:
        raise ValueError("no measurements")
    points = {k: summarize(v) for k, v in samples.items()}
    runs = []
    for (workers, rate), point in sorted(points.items()):
        entry = {
            "workers": workers,
            "arrival_per_second": rate,
            "runs": len(samples[workers, rate]),
            "measurements": point,
        }
        if not rate and (1, 0) in points:
            base = points[1, 0]["complete_input_mbps"]["median"]
            if base:
                entry["complete_speedup"] = (
                    point["complete_input_mbps"]["median"] / base
                )
                entry["parallel_efficiency"] = entry["complete_speedup"] / workers
        if rate and (workers, 0) in points:
            entry["offered_over_capacity"] = rate / points[workers, 0]["qps"]["median"]
        runs.append(entry)
    return {
        "schema": "secvec.scale.summary.v1",
        "identity": fixed,
        "files_sha256": sorted(digests),
        "points": runs,
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("files", type=Path, nargs="+")
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    try:
        result = compare(args.files)
        with publish(args.out) as stream:
            stream.write(dump(result) + b"\n")
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        OverflowError,
    ) as exc:
        p.error(str(exc))


if __name__ == "__main__":
    main()
