"""Validate and compare private aggregate shadow windows.

  python3 telemetry.py now.jsonl --previous last.jsonl --out change.json

One file contains a single configured service and route group, engine,
model and settings. Use an interval sequence shared by workers. Map a
version digest back to its signed local manifest separately. Counts are
observations, never labels. Use feedback.py for authorized paired cases.
"""

import argparse
import hashlib
import json
import math
import re
from collections import Counter
from pathlib import Path

from score import publish, read_jsonl

SCHEMA = "secvec.shadow.window.v1"
DIGESTS = ("engine_sha256", "model_sha256", "config_sha256")
SCOPE = ("application_id", "route_group")
COUNTS = (
    "count",
    "incomplete",
    "protocol",
    "policy",
    "unknown",
    "invalid",
    "intervention",
    "small",
    "overflow",
)
DECISIONS = ("pass", "alert", "review", "incomplete_only", "error")
ACTIONS = ("unavailable", "ALLOW", "OBSERVE", "REVIEW", "WOULD_BLOCK")
FAILURES = (
    "none",
    "busy",
    "closed",
    "admission_cap",
    "deadline",
    "canceled",
    "configuration",
    "other",
    "instrumentation",
)
HIST = {
    "bytes": 33,
    "fields": 33,
    "kept": 33,
    "latency_ns": 34,
    "request_score": 11,
    "field_risk": 11,
    "media": 9,
    "encoding_depth": 5,
    "action": 5,
    "decision": 5,
    "support": 4,
    "failure": len(FAILURES),
}
LIMITS = {
    "decision": 4,
    "action": 4,
    "media": 8,
    "location": 5,
    "role": 9,
    "family": 14,
    "behavior": 14,
    "basis": 8,
    "depth": 4,
    "status": 255,
    "review": 4095,
    "issues": (1 << 21) - 1,
    "reasons": (1 << 19) - 1,
}
KEYS = set(DIGESTS + SCOPE + COUNTS) | {
    "schema",
    "worker",
    "interval",
    "hist",
    "clusters",
}


def require(ok):
    if not ok:
        raise ValueError("invalid or inconsistent shadow window")


def number(n, ceiling=(1 << 64) - 1):
    return type(n) is int and 0 <= n <= ceiling


def validate(q):
    require(type(q) is dict and set(q) == KEYS and q["schema"] == SCHEMA)
    for k in DIGESTS + SCOPE:
        v = q[k]
        require(
            type(v) is str
            and len(v) == (64 if k in DIGESTS else 32)
            and re.fullmatch("[0-9a-f]+", v)
            and int(v, 16) != 0
        )
    require(number(q["worker"], 65535) and number(q["interval"]) and q["interval"])
    n = q["count"]
    require(number(n) and all(number(q[k], n) for k in COUNTS))
    h = q["hist"]
    require(type(h) is dict and set(h) == set(HIST))
    for k, size in HIST.items():
        bins = h[k]
        require(
            type(bins) is list
            and len(bins) == size
            and all(number(x, n) for x in bins)
            and sum(bins) == n
        )
    require(h["action"][4] <= min(h["decision"][1], h["support"][3]))
    require(h["action"][1] <= min(h["decision"][0], n - q["intervention"]))
    require(
        h["decision"][4] == n - h["failure"][0] and q["invalid"] == h["failure"][-1]
    )
    require(
        h["decision"][3] + h["decision"][4] <= q["incomplete"] <= n - h["decision"][0]
    )
    require(q["invalid"] <= h["decision"][4] <= q["incomplete"])
    require(
        q["intervention"] >= n - h["decision"][0]
        and q["intervention"] >= sum(h["action"][2:])
        and q["intervention"]
        >= max(q[k] for k in ("incomplete", "protocol", "policy", "unknown"))
    )
    cells = q["clusters"]
    require(type(cells) is list and len(cells) <= 128)
    total = q["small"] + q["overflow"]
    seen = set()
    left = {k: h[k].copy() for k in ("action", "decision", "media", "encoding_depth")}
    for c in cells:
        require(type(c) is dict and set(c) == set(LIMITS) | {"count"})
        require(all(number(c[k], v) for k, v in LIMITS.items()))
        key = tuple(c[k] for k in LIMITS)
        require(key not in seen and number(c["count"], n) and c["count"] >= 5)
        require(c["action"] != 1)
        if c["decision"] == 0:
            require(c["action"] in (0, 2))
        elif c["decision"] == 1:
            require(c["action"] in (0, 2, 3, 4))
        else:
            require(c["action"] in (0, 3))
        if c["action"] == 4:
            require(
                c["decision"] == 1
                and c["basis"]
                and c["behavior"]
                and c["location"]
                and not any(c[k] for k in ("status", "review", "reasons", "issues"))
            )
        for k, hist in left.items():
            j = c["depth" if k == "encoding_depth" else k]
            hist[j] -= c["count"]
            require(hist[j] >= 0)
        seen.add(key)
        total += c["count"]
    require(total == q["intervention"])


def rate(x, n):
    return x / n if n else None


def merge(path):
    by_key = Counter()
    seen = set()
    identity = None
    count = Counter()
    h = {k: [0] * v for k, v in HIST.items()}
    digest = hashlib.sha256()
    for i, q in enumerate(read_jsonl(path)):
        if i >= 32768:
            raise ValueError("too many intervals in a file")
        validate(q)
        header = {k: q[k] for k in DIGESTS + SCOPE}
        if identity is None:
            identity = header
        if identity != header:
            raise ValueError("mixed versions, configuration or scope")
        key = (q["interval"], q["worker"])
        if key in seen:
            raise ValueError("duplicate worker interval")
        seen.add(key)
        digest.update(
            json.dumps(q, sort_keys=True, separators=(",", ":")).encode() + b"\n"
        )
        count.update({k: q[k] for k in COUNTS})
        for metric, v in q["hist"].items():
            for j, x in enumerate(v):
                h[metric][j] += x
        for c in q["clusters"]:
            by_key[tuple(c[k] for k in LIMITS)] += c["count"]
            if len(by_key) > 65536:
                raise ValueError("split collection into shorter periods")
    if not seen:
        raise ValueError("empty collection")
    n = count["count"]
    labels = dict(zip(DECISIONS, h["decision"], strict=True))
    acts = dict(zip(ACTIONS, h["action"], strict=True))
    # Counter union drops zeros. Keep zero rates separate from undefined ones.
    rates = {
        k: rate(x, n) for k, x in {**count, **labels, **acts}.items() if k != "count"
    }
    rates["would_block_among_observed"] = rate(
        acts["WOULD_BLOCK"], n - acts["unavailable"]
    )
    summary = {
        "identity": identity,
        "ordered_sha256": digest.hexdigest(),
        "windows": len(seen),
        "interval": [min(seen)[0], max(seen)[0]],
        "workers": len({w for _, w in seen}),
        "totals": dict(count),
        "detection": labels,
        "actions": acts,
        "failures": dict(zip(FAILURES, h["failure"], strict=True)),
        "rates": rates,
        "hist": h,
    }
    summary["largest_interventions"] = [
        dict(zip(LIMITS, key, strict=True), count=x)
        for key, x in sorted(by_key.items(), key=lambda p: (-p[1], p[0]))[:32]
    ]
    return summary, by_key


def distance(first, second):
    """Jensen-Shannon distance in [0,1]. Empty observations have no distance."""
    n, m = sum(first), sum(second)
    if not n or not m:
        return None

    def term(p, mid):
        return p * math.log2(p / mid) if p else 0.0

    v = 0.0
    for a, b in zip(first, second, strict=True):
        p, q = a / n, b / m
        mid = (p + q) / 2
        v += (term(p, mid) + term(q, mid)) / 2
    return math.sqrt(max(0.0, min(1.0, v)))


def compare(previous, current):
    a, old = merge(previous)
    b, new = merge(current)
    if any(a["identity"][k] != b["identity"][k] for k in SCOPE):
        raise ValueError("scope or pseudonymization changed")
    changed = [k for k in DIGESTS if a["identity"][k] != b["identity"][k]]
    if not changed and a["interval"][1] >= b["interval"][0]:
        raise ValueError("shadow windows overlap or are reversed")
    drift = {k: distance(a["hist"][k], b["hist"][k]) for k in HIST}
    delta = {
        k: v - a["rates"][k] if v is not None and a["rates"][k] is not None else None
        for k, v in b["rates"].items()
    }
    fresh = [x for k, x in new.items() if k not in old]
    return {
        "previous": a,
        "current": b,
        "version_changes": changed,
        "rate_delta": delta,
        "jensen_shannon_distance": drift,
        "previously_unreported_cells": len(fresh),
        "previously_unreported_observations": sum(fresh),
        # Rare and overflow cells are unavailable for identity comparisons.
        "censored": any(
            q["totals"]["small"] or q["totals"]["overflow"] for q in (a, b)
        ),
        "paired": False,
    }


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("current", type=Path)
    p.add_argument("--previous", type=Path)
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args(argv)
    result = (
        compare(args.previous, args.current)
        if args.previous
        else {"current": merge(args.current)[0]}
    )
    result["schema"] = "secvec.shadow.summary.v1"
    result["labels_available"] = False
    with publish(args.out) as out:
        out.write(json.dumps(result, sort_keys=True, allow_nan=False).encode() + b"\n")


if __name__ == "__main__":
    main()
