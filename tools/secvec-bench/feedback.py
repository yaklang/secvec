"""Reproduce a private shadow observation before comparing a candidate.

Use a development corpus of authorized, sanitized or synthetic reproductions.
Each row's metadata.observed contains decision (alert/review/pass/incomplete),
incomplete (boolean) and issues (integer). Optional protocol_anomaly,
policy_violation and review_reasons bind additional symptoms. These observations
never replace the original or independently reviewed labels. An incomplete
row without an alert or review has decision "incomplete".

  python3 feedback.py pin --corpus cases --baseline ./release --out lock.json
  python3 feedback.py check --corpus cases --baseline ./release \
      --candidate ./next --lock lock.json --out diff.json

Both binaries must be trusted local secvec-replay builds. Pin accepts --settings
with a JSON object of replay limits (flag names without a leading dash). Supply
the same --profile on both invocations when using a trusted HTTP profile.
Keep the lock, profile and all inputs and results outside the checkout. A lock
binds bytes and settings, not the authenticity of the supplied observations.
"""

import argparse
import json
import os
import subprocess
import tempfile
from collections import Counter, defaultdict
from contextlib import contextmanager
from pathlib import Path

import corpus
from score import check_record, publish, read_jsonl

SCHEMA = "secvec.feedback.v1"
HTTP_DEFAULTS = {
    "max-fields": 8192,
    "max-decode-bytes": 131072,
    "max-payload-bytes": 131072,
    "min-k": 2,
    "max-k": 32,
    "standard-bytes": 0,
    "record-reserve": False,
    "content-decoded": False,
    "closed": False,
}


def configuration(mode, settings, profile):
    defaults = HTTP_DEFAULTS if mode == "http" else {"dim": 128}
    if not isinstance(settings, dict) or settings.keys() - defaults.keys():
        raise ValueError("unsupported feedback configuration")
    for key, value in settings.items():
        if type(value) is not type(defaults[key]) or not 0 <= value <= 0x7FFFFFFF:
            raise ValueError("invalid feedback setting")
    cfg = defaults | settings
    if (profile and mode != "http") or (cfg.get("closed") and not profile):
        raise ValueError("incompatible trusted profile")
    if mode == "payload" and cfg["dim"] not in (64, 128):
        raise ValueError("invalid payload model width")
    if mode == "http" and (
        min(cfg["max-fields"], cfg["max-payload-bytes"], cfg["max-decode-bytes"]) == 0
        or cfg["record-reserve"]
        and cfg["standard-bytes"] == 0
        or cfg["max-k"]
        and cfg["max-k"] < cfg["min-k"]
    ):
        raise ValueError("inconsistent HTTP limits")
    return cfg


def checked_state(rec, row, n):
    check_record(rec, row, {}, n)
    required = {"mode", "payload_bytes", "issues", "evidence"}
    if rec["input_type"] == "http":
        required.update(("fields", "omitted", "protocol_anomaly", "policy_violation"))
    if row.get("schema") != "secvec.replay.v1" or not required <= row.keys():
        raise ValueError(f"incomplete or incompatible replay record at row {n}")
    if row["alert"]:
        decision = "alert"
    elif row["review"]:
        decision = "review"
    else:
        decision = "incomplete" if row["incomplete"] else "pass"
    return {
        "decision": decision,
        "incomplete": row["incomplete"],
        "issues": row["issues"],
        "protocol_anomaly": row.get("protocol_anomaly", False),
        "policy_violation": row.get("policy_violation", 0),
        "review_reasons": row.get("review_reasons", 0),
        "payload_bytes": row["payload_bytes"],
        "fields": row.get("fields", 0),
        "omitted": row.get("omitted", 0),
        # Keep a per-row indicator even for a score or attribution change
        # that does not alter the outcome or any of the counters above.
        "result_sha256": corpus.stable(row),
        # Bind evidence changes without copying arbitrary detector text.
        "evidence_sha256": corpus.stable(
            [row.get(k) for k in ("family", "source", "evidence")]
        ),
    }


def reproduced(record, before):
    metadata = record.get("metadata")
    obs = metadata.get("observed") if isinstance(metadata, dict) else None
    required = {"decision", "incomplete", "issues"}
    allowed = required | {"protocol_anomaly", "policy_violation", "review_reasons"}
    return (
        isinstance(obs, dict)
        and required <= obs.keys() <= allowed
        and all(type(v) is type(before[k]) and v == before[k] for k, v in obs.items())
    )


def regressions(label, a, b):
    """Keep coverage, attack decisions, protocol and business policy separate."""
    old, new = a["decision"], b["decision"]
    if (b["incomplete"] and not a["incomplete"]) or b["issues"] & ~a["issues"]:
        yield "coverage_loss"
    if (
        b["omitted"] > a["omitted"]
        or b["payload_bytes"] < a["payload_bytes"]
        or b["fields"] < a["fields"]
    ):
        yield "reduced_scan"
    if label == "attack" and old == "alert" and new != "alert":
        yield "lost_attack"
    if label == "benign" and old != new:
        if new == "alert":
            yield "new_false_alert"
        elif new == "review":
            yield "alert_to_review" if old == "alert" else "new_review"
    if (
        label == "protocol_anomaly"
        and a["protocol_anomaly"]
        and not b["protocol_anomaly"]
    ):
        yield "protocol_marker_lost"
    if label == "business_anomaly" and a["policy_violation"] & ~b["policy_violation"]:
        yield "policy_marker_lost"


@contextmanager
def replay(exe, path, mode, cfg, profile):
    cmd = [exe.resolve(strict=True), "-input-sha256", "-mode", mode]
    cmd.extend(f"-{k}={str(v).lower()}" for k, v in sorted(cfg.items()))
    if profile:
        cmd += ["-profile", profile.resolve(strict=True)]
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "rows"
        with open(f"{path}.bin", "rb") as src, out.open("xb") as dst:
            # Never mirror a child diagnostic that could contain untrusted bytes.
            status = subprocess.run(
                cmd, stdin=src, stdout=dst, stderr=subprocess.DEVNULL, check=False
            )
        if status.returncode:
            raise ValueError(
                f"feedback replay failed with exit code {status.returncode}"
            )
        yield out


def read_config(path):
    def unique(items):
        if len(dict(items)) != len(items):
            raise ValueError("duplicate feedback key")
        return dict(items)

    cfg = json.loads(path.read_bytes(), object_pairs_hook=unique)
    if not isinstance(cfg, dict):
        raise TypeError("expected a JSON object")
    return cfg


def binding(args):
    path = args.corpus
    manifest = Path(f"{path}.manifest.json")
    # Enforce development use before opening any frame, even for a stale lock.
    if corpus.load(manifest)["split"] != "development":
        raise ValueError("only development reproductions are eligible")
    meta = corpus.manifest(path)
    mode = meta["input_type"]
    prior = None
    if args.command == "check":
        prior = read_config(args.lock)
        options = prior.get("settings")
    else:
        options = read_config(args.settings) if args.settings else {}
    lock = {
        "schema": SCHEMA,
        "mode": mode,
        "rows": meta["rows"],
        "manifest_sha256": corpus.file_sha(manifest),
        "frames_sha256": meta["files"]["bin"]["sha256"],
        "settings": configuration(mode, options, args.profile),
        "profile_sha256": corpus.file_sha(args.profile) if args.profile else None,
        "baseline_sha256": corpus.file_sha(args.baseline),
    }
    lock["binding_sha256"] = corpus.stable(lock)
    if prior is not None:
        expected = lock | {"trace_sha256": prior.get("trace_sha256")}
        if corpus.stable(prior) != corpus.stable(expected):
            raise ValueError("feedback lock mismatch")
    return lock, prior


def inspect(args):
    identity, prior = binding(args)
    inputs = args.corpus, identity["mode"], identity["settings"], args.profile
    with replay(args.baseline, *inputs) as base:
        lock = identity | {"trace_sha256": corpus.file_sha(base)}
        if prior is not None and prior != lock:
            raise ValueError("release trace is no longer reproducible")
        records = corpus.rows(args.corpus)
        for n, ((rec, _), row) in enumerate(
            zip(records, read_jsonl(base), strict=True)
        ):
            if not reproduced(rec, checked_state(rec, row, n)):
                raise ValueError(f"release did not reproduce observation at row {n}")
        if prior is None:
            report = lock
        else:
            candidate = corpus.file_sha(args.candidate)
            with replay(args.candidate, *inputs) as proposed:
                report = compare(args.corpus, lock, base, proposed)
            if candidate != corpus.file_sha(args.candidate):
                raise ValueError("candidate changed during replay")
            report["candidate_sha256"] = candidate
        if binding(args) != (identity, prior):
            raise ValueError("feedback input changed during replay")
        return report


def compare(path, lock, base, proposed):
    transitions, failures, changes = defaultdict(Counter), Counter(), []
    counts = {k: defaultdict(Counter) for k in ("before", "after")}
    for i, ((rec, _), before, after) in enumerate(
        zip(corpus.rows(path), read_jsonl(base), read_jsonl(proposed), strict=True)
    ):
        label = rec["reviewed_label"]
        a, b = checked_state(rec, before, i), checked_state(rec, after, i)
        transitions[label][f"{a['decision']}->{b['decision']}"] += 1
        for side, obs in (("before", a), ("after", b)):
            c = counts[side][label]
            c["rows"] += 1
            c[obs["decision"]] += 1
            c["any_incomplete"] += int(obs["incomplete"])
            c["protocol_anomaly"] += int(obs["protocol_anomaly"])
            c["policy_violation"] += int(bool(obs["policy_violation"]))
        if a == b:
            continue
        flags = list(regressions(label, a, b))
        failures.update(flags)
        changes.append(
            {"id": i, "label": label, "before": a, "after": b, "flags": flags}
        )
    return {
        "schema": SCHEMA,
        "baseline": lock,
        "candidate_trace_sha256": corpus.file_sha(proposed),
        "counts": counts,
        "transitions": transitions,
        "flags": failures,
        "changed": changes,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("pin", "check"):
        p = sub.add_parser(name)
        for key in ("corpus", "baseline", "out"):
            p.add_argument("--" + key, type=Path, required=True)
        p.add_argument("--profile", type=Path)
        if name == "pin":
            p.add_argument("--settings", type=Path)
        else:
            p.add_argument("--lock", type=Path, required=True)
            p.add_argument("--candidate", type=Path, required=True)
    args = parser.parse_args(argv)
    mask = os.umask(0o077)
    try:
        with publish(args.out) as out:
            result = inspect(args)
            out.write(corpus.dump(result) + b"\n")
    finally:
        os.umask(mask)
    return int(bool(result.get("flags")))


if __name__ == "__main__":
    raise SystemExit(main())
