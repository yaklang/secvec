"""Paired offline evaluation of an experimental HTTP shadow policy.

Replay identical frames with secvec-replay -input-sha256 on the baseline and
with -input-sha256 -shadow complete on the candidate, only when the source
contract asserts complete records. Use "partial" or "unknown" otherwise.
Supply the two JSONL files as --previous and --rows. --pairs is private.
Original labels are never inferred from model output or production passes.
"""

import argparse
import math
import os
from collections import Counter
from contextlib import ExitStack
from pathlib import Path

import score
from bench_metrics import ScoreRanking, estimate, ratio
from corpus import LABELS, dump, file_sha, stable

SCHEMA = "secvec.shadow.v1"
ACTIONS = ("ALLOW", "OBSERVE", "REVIEW", "WOULD_BLOCK")
STATUS = (
    "incomplete",
    "protocol_error",
    "decode_error",
    "budget_exceeded",
    "model_error",
    "policy_violation",
    "unknown_context",
    "configuration_error",
)
REASONS = (
    "no_alert",
    "pending_review",
    "unverified_input",
    "unclear_coverage",
    "protocol_discrepancy",
    "contract_mismatch",
    "model_unavailable",
    "no_behavior",
    "no_attribution",
    "field_not_retained",
    "unsupported_field",
    "competing_context",
    "uncertain_encoding",
    "no_request_support",
    "no_value_support",
    "unsupported_behavior",
    "no_bound_relation",
    "unsupported_request_line",
    "invalid_configuration",
)
TARGETS_PPM = (1000, 500, 100, 10, 1)
SHADOW_KEYS = frozenset(
    [
        "action",
        "status",
        "reasons",
        "issues",
        "source",
        "behavior",
        "basis",
        "track",
        "family",
        "index",
        "location",
        "rank",
        "role",
        "container",
        "encoding_depth",
        "field_risk",
        "request_hit",
        "request_high",
        "value_high",
        "value_tested",
        "scored",
        "request_score",
        "value_score",
    ]
)
SOURCES = (
    "",
    "request",
    "policy",
    "signal",
    "behavior",
    "confirmation",
    "value",
    "scalar",
    "review",
)
CONTAINERS = {
    "": ("",),
    "path": ("path",),
    "query": ("query",),
    "cookie": ("cookie",),
    "header": ("header",),
    "body": ("form", "json", "multipart", "rpc", "opaque"),
}
# Behavior, family and structural provenance must agree. Callback and
# template evidence are diagnostic only. Basis zero means no corroboration.
EVIDENCE = {
    0: (("",), ()),
    1: (("",), ()),
    2: (("AtkCMDi",), (2, 6)),
    3: (("AtkSSTI",), ()),
    4: (("AtkSQLi",), (1, 6, 7)),
    5: (("AtkXXE",), (5,)),
    6: (("ReconScannerProbe", "AtkPathTraversal"), (3, 6)),
    7: (("AtkXSS",), (4, 6)),
    8: (("AtkCodeWebShell",), (6,)),
    9: (("AtkPromptInjection",), (8,)),
    10: (("AtkDeserialization",), ()),
    11: (("AtkSSRF",), ()),
    12: (("AtkAuthTamper",), ()),
    13: (("AtkCRLF",), ()),
    14: (("",), ()),
}


def upper95(k, n):
    """Exact one-sided binomial bound, assuming independent identical trials."""
    if not 0 <= k <= n:
        raise ValueError("invalid count")
    if not n:
        return None
    if not k:
        return -math.expm1(math.log(0.05) / n)
    if k == n:
        return 1.0
    # Invert Pr[X <= k] = .05. Above the observed proportion every
    # preceding mass is smaller. Sum relative to P(X=k) to avoid underflow.
    log_c = math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)
    lo, hi = k / n, 1.0
    for _ in range(60):
        p = (lo + hi) / 2
        if p == lo or p == hi:
            break
        log_mass = log_c + k * math.log(p) + (n - k) * math.log1p(-p)
        mass = total = 1.0
        for i in range(k, 0, -1):
            mass *= i * (1 - p) / ((n - i + 1) * p)
            total += mass
            if mass < total * 1e-16:
                break
        if log_mass + math.log(total) > math.log(0.05):
            lo = p
        else:
            hi = p
    return hi


def false_blocks(k, n):
    upper = upper95(k, n)
    return {
        **estimate(k, n),
        "per_million": ratio(k * 1_000_000, n),
        "iid_upper95_ppm": upper * 1e6 if upper is not None else None,
        "targets": [
            {
                "ppm": p,
                "observed_within": k * 1_000_000 <= p * n if n else None,
                "iid_upper_within": upper * 1e6 <= p if n else None,
                "zero_error_min_n": math.ceil(math.log(0.05) / math.log1p(-p / 1e6)),
            }
            for p in TARGETS_PPM
        ],
    }


def validate(row):
    s = row.get("shadow")
    if (
        row.get("schema") != SCHEMA
        or not isinstance(s, dict)
        or s.keys() != SHADOW_KEYS
        or s.get("action") not in ACTIONS
    ):
        raise ValueError("expected shadow audit")
    if row.get("input") not in ("complete", "partial", "unknown"):
        raise ValueError("missing capture contract")
    for key in ("alert", "review", "incomplete", "protocol_anomaly"):
        if type(row.get(key)) is not bool:
            raise ValueError(f"invalid {key}")
    for key in ("fields", "k", "issues", "policy_violation", "bytes"):
        if type(row.get(key)) is not int or row[key] < 0:
            raise ValueError(f"invalid {key}")
    if row["k"] > row["fields"] or (row["alert"] and row["review"]):
        raise ValueError("inconsistent detector output")
    for key in ("scored", "request_hit", "request_high", "value_tested", "value_high"):
        if type(s.get(key)) is not bool:
            raise ValueError(f"invalid {key}")
    for key in ("request_score", "value_score", "field_risk"):
        if type(s.get(key)) not in (float, int) or not 0 <= s[key] <= 1:
            raise ValueError(f"invalid {key}")
    for key in (
        "status",
        "reasons",
        "rank",
        "index",
        "issues",
        "behavior",
        "basis",
        "role",
        "encoding_depth",
        "track",
    ):
        if type(s.get(key)) is not int or s[key] < 0:
            raise ValueError(f"invalid {key}")
    if (
        s["behavior"] not in EVIDENCE
        or s["source"] not in SOURCES
        or s["location"] not in tuple(CONTAINERS)
        or s["container"] not in CONTAINERS[s["location"]]
        or s["role"] > 9
        or s["encoding_depth"] > 255
        or s["track"] > 1
        or s["issues"] >> 21
    ):
        raise ValueError("unknown evidence metadata")
    families, bases = EVIDENCE[s["behavior"]]
    if (
        s["family"] not in families
        or s["basis"]
        and s["basis"] not in bases
        or bool(s["behavior"]) != (s["source"] == "behavior")
    ):
        raise ValueError("inconsistent evidence provenance")
    status, reason, action = s["status"], s["reasons"], s["action"]
    if status >> len(STATUS) or reason >> len(REASONS) or s["issues"] != row["issues"]:
        raise ValueError("unknown status, reason or issue mismatch")
    unsupported_line = bool(reason & (1 << 17))
    if bool(row["issues"]) != row["incomplete"] or bool(status & 1) != (
        row["incomplete"] or row["input"] == "partial" or unsupported_line
    ):
        raise ValueError("coverage mismatch")
    if (
        (row["protocol_anomaly"] or unsupported_line)
        and not status & 2
        or bool(row["policy_violation"]) != bool(status & 32)
    ):
        raise ValueError("missing protocol or policy status")
    if (
        row["input"] != "complete" or unsupported_line or not row["bytes"]
    ) and not status & 64:
        raise ValueError("unverified contract")
    if (
        s["scored"] != bool(row["bytes"])
        or not s["value_tested"]
        and (s["value_high"] or s["value_score"])
        or s["value_tested"]
        and (not s["rank"] or not row["alert"])
        or s["request_high"]
        and not s["request_hit"]
    ):
        raise ValueError("invalid scoring state")
    if s["rank"] > row["k"] or s["rank"] and s["index"] >= row["fields"]:
        raise ValueError("field not present")
    if action == "WOULD_BLOCK":
        if (
            not row["alert"]
            or row["review"]
            or status
            or reason
            or not s["rank"]
            or not s["basis"]
            or s["container"] not in ("query", "cookie", "form", "json")
            or s["encoding_depth"] > 1
            or s.get("source") != "behavior"
            or not s.get("family")
            or not s["request_high"]
            or not s["request_hit"]
            or not s["value_high"]
        ):
            raise ValueError("unsupported shadow block")
    elif not reason:
        raise ValueError("unexplained abstention")
    if action == "ALLOW" and (status or row["alert"] or row["review"]):
        raise ValueError("invalid automatic pass")
    if action == "OBSERVE" and not status and not row["alert"]:
        raise ValueError("unexplained observation")
    if (action == "REVIEW") != (row["review"] or bool(status & 1)):
        raise ValueError("lost or fabricated review")


class Calibration:
    """Request-forest calibration on labeled rows and fixed, predeclared cuts."""

    def __init__(self):
        self.bins = [[0, 0, 0.0] for _ in range(10)]
        self.loss = 0.0
        self.curve = {
            x: [0, 0, 0, 0] for x in (0.5, 0.75, 0.9, 0.95, 0.99, 0.999, 0.9999)
        }

    def add(self, y, s):
        if not s["scored"]:
            return
        p = s["request_score"]
        b = self.bins[min(9, int(10 * p))]
        b[0] += 1
        b[1] += y
        b[2] += p
        self.loss += (p - y) ** 2
        if s["status"]:
            return
        # Model-only diagnostic. The policy itself does not select on p.
        for threshold, counts in self.curve.items():
            if max(p, 1 - p) >= threshold:
                counts[0] += 1
                counts[1] += (p >= 0.5) != y
                counts[2] += p >= 0.5 and not y
                counts[3] += p < 0.5 and y

    def report(self, labeled):
        n = sum(b[0] for b in self.bins)
        return {
            "score": "raw_request_forest",
            "scored": n,
            "missing": labeled - n,
            "brier": ratio(self.loss, n),
            "ece10": ratio(sum(abs(y - p) for _, y, p in self.bins), n),
            "bins": [
                {"n": size, "positive": y, "mean_score": ratio(p, size)}
                for size, y, p in self.bins
            ],
            "complete_known_risk_coverage": [
                {
                    "confidence": x,
                    "n": count,
                    "coverage": ratio(count, labeled),
                    "selective_risk": ratio(wrong, count),
                    "fp": fp,
                    "fn": fn,
                }
                for x, (count, wrong, fp, fn) in self.curve.items()
            ],
        }


def detection(c, prefix):
    tp, fp = c[prefix + "attack"], c[prefix + "benign"]
    return {
        "recall": estimate(tp, c["attack"]),
        "fpr": estimate(fp, c["benign"]),
        "precision": estimate(tp, tp + fp),
    }


def decision(row):
    if row["alert"]:
        return "alert"
    if row["review"]:
        return "review"
    return "incomplete" if row["incomplete"] else "pass"


def view(row):
    return {
        k: row[k]
        for k in (
            "alert",
            "review",
            "incomplete",
            "issues",
            "policy_violation",
            "protocol_anomaly",
            "review_reasons",
            "fields",
            "k",
            "payload_bytes",
            "shadow",
        )
        if k in row and (k != "shadow" or row.get("schema") == SCHEMA)
    }


class Assessment:
    """One row per original input, including unknown labels and coverage gaps."""

    def __init__(self):
        self.counts = Counter()
        self.transitions = Counter()
        self.policy_transitions = Counter()
        self.by_label = Counter()
        self.abstentions = Counter()
        self.flags = Counter()
        self.actions = Counter()
        self.calibration = Calibration()
        self.ranking = ScoreRanking("raw_request_forest")
        self.confidence = Counter()
        self.identities = {}
        self.captures = Counter()

    def add(self, rec, previous, row, *, family=None):
        validate(row)
        c = self.counts
        s = row["shadow"]
        label = rec["reviewed_label"]
        if label not in LABELS:
            raise ValueError("invalid reviewed label")
        block = s["action"] == "WOULD_BLOCK"
        alert = row["alert"]
        incomplete = bool(s["status"] & 1)
        c["rows"] += 1
        c[label] += 1
        c["input_bytes"] += row["bytes"]
        c["detector_completed_bytes"] += 0 if row["incomplete"] else row["bytes"]
        c["completed_bytes"] += (
            0 if incomplete or row["input"] != "complete" else row["bytes"]
        )
        c["detector_incomplete"] += row["incomplete"]
        c["alert"] += alert
        c["review"] += row["review"]
        c["review_" + label] += row["review"]
        c["intervention"] += s["action"] != "ALLOW"
        c["intervention_" + label] += s["action"] != "ALLOW"
        c["alert_" + label] += alert
        c["previous_" + label] += previous["alert"]
        if previous.get("schema") == SCHEMA:
            validate(previous)
            old = previous["shadow"]["action"]
            c["previous_policy_rows"] += 1
            c["previous_block_" + label] += old == "WOULD_BLOCK"
            self.policy_transitions[label + "/" + old + "/" + s["action"]] += 1
        c["block_" + label] += block
        c["complete_alert_" + label] += (
            alert and not incomplete and row["input"] == "complete"
        )
        c["protocol"] += bool(s["status"] & 2)
        c["detector_protocol"] += row["protocol_anomaly"]
        c["policy"] += bool(row["policy_violation"])
        self.actions[s["action"]] += 1
        self.captures[row["input"]] += 1
        self.confidence[label + "/" + rec["label_confidence"]] += 1
        self.by_label[label + "/" + s["action"]] += 1
        self.transitions[label + "/" + decision(previous) + "/" + decision(row)] += 1
        for i, name in enumerate(STATUS):
            if s["status"] & (1 << i):
                self.flags[name] += 1
        for i, name in enumerate(REASONS):
            if s["reasons"] & (1 << i):
                self.abstentions[name] += 1
        if label in ("attack", "benign"):
            self.calibration.add(label == "attack", s)
            self.ranking.add(label == "attack", s["request_score"] if s["scored"] else None)
            if s["action"] in ("WOULD_BLOCK", "ALLOW"):
                c["decided_labeled"] += 1
                c["wrong"] += block != (label == "attack")
        if label == "attack" and family:
            c["family_truth"] += 1
            c["classified"] += bool(s["family"])
            c["correct"] += s["family"] == family
        # Store only digest and small integer flags. A label disagreement
        # excludes that digest from the secondary benign-only bound, never
        # from the primary rates. Any false block counts for the whole group.
        key = bytes.fromhex(rec["sha256"])
        mask = (1 if label == "benign" else 2) | (4 if block else 0)
        self.identities[key] = self.identities.get(key, 0) | mask

    def report(self):
        c, actions = self.counts, self.actions
        n = c["rows"]
        if not n:
            raise ValueError("empty assessment")
        if c["previous_policy_rows"] not in (0, n):
            raise ValueError("mixed previous replay formats")
        distinct = Counter(self.identities.values())
        unique = len(self.identities)
        labeled = c["benign"] + c["attack"]
        return {
            "rows": n,
            "labels": self.confidence,
            "captures": self.captures,
            "unscored_labels": n - labeled,
            "previous_detection": detection(c, "previous_"),
            "previous_blocking": detection(c, "previous_block_")
            if c["previous_policy_rows"]
            else None,
            "policy_transitions": self.policy_transitions,
            "detection": detection(c, "alert_"),
            "complete_detection_full_denominator": detection(c, "complete_alert_"),
            "blocking": {
                **detection(c, "block_"),
                "false_blocks": false_blocks(c["block_benign"], c["benign"]),
                "all_row_share": estimate(actions["WOULD_BLOCK"], n),
                "alert_coverage": estimate(actions["WOULD_BLOCK"], c["alert"]),
                "positive_alert_coverage": estimate(
                    c["block_attack"], c["alert_attack"]
                ),
                "automatic_coverage": estimate(
                    actions["WOULD_BLOCK"] + actions["ALLOW"], n
                ),
                "labeled_automatic_coverage": estimate(c["decided_labeled"], labeled),
                "selective_risk": estimate(c["wrong"], c["decided_labeled"]),
            },
            "family": {
                "coverage": estimate(c["classified"], c["family_truth"]),
                "accuracy": estimate(c["correct"], c["family_truth"]),
                "accuracy_when_classified": estimate(c["correct"], c["classified"]),
            },
            "actions": actions,
            "label_actions": self.by_label,
            "detection_transitions": self.transitions,
            "status": self.flags,
            "abstentions": self.abstentions,
            "review": estimate(c["review"], n),
            "benign_review": estimate(c["review_benign"], c["benign"]),
            "policy_review": estimate(actions["REVIEW"], n),
            "intervention_including_observe": estimate(c["intervention"], n),
            "benign_intervention": estimate(c["intervention_benign"], c["benign"]),
            "protocol_anomaly": estimate(c["protocol"], n),
            "detector_protocol_anomaly": estimate(c["detector_protocol"], n),
            "policy_violation": estimate(c["policy"], n),
            "detector_incomplete": estimate(c["detector_incomplete"], n),
            "incomplete": estimate(self.flags["incomplete"], n),
            "unknown": estimate(self.flags["unknown_context"], n),
            "input_bytes": c["input_bytes"],
            "detector_byte_coverage": ratio(
                c["detector_completed_bytes"], c["input_bytes"]
            ),
            "complete_input_byte_coverage": ratio(
                c["completed_bytes"], c["input_bytes"]
            ),
            "calibration": self.calibration.report(labeled),
            "score_ranking": self.ranking.report(),
            "independence": {
                "unique_sha256": unique,
                "repeat_ratio": (n - unique) / n,
                "mixed_benign_digests": distinct[3] + distinct[7],
                "unique_benign_false_blocks": false_blocks(
                    distinct[5], distinct[1] + distinct[5]
                ),
                "independent_samples": None,
                "scope": "Descriptive only. Exact deduplication does not prove independence or label quality. "
                "Intervals assume IID. No production operating point is certified.",
            },
        }


def assess(args, pairs=None):
    if args.pairs and args.out.resolve() == args.pairs.resolve():
        raise ValueError("summary and private pairs require different paths")
    desc, data = score.dataset(args)
    if desc["input_type"] != "http" or args.benchmark not in (
        "B07",
        "B08",
        "B09",
        "B10",
    ):
        raise ValueError("expected an HTTP development or frozen business panel")
    previous = score.run_meta(
        args.previous, args.previous_revision, None, desc, args.previous_config
    )
    current = score.run_meta(args.rows, args.revision, None, desc, args.config)
    metrics = Assessment()
    for n, ((rec, _), old, row) in enumerate(
        zip(
            data,
            score.read_jsonl(args.previous),
            score.read_jsonl(args.rows),
            strict=True,
        )
    ):
        score.check_record(rec, old, previous, n)
        score.check_record(rec, row, current, n)
        if old.get("schema") not in ("secvec.replay.v1", SCHEMA):
            raise ValueError("unrecognized previous replay")
        metrics.add(rec, old, row, family=rec.get("attack_family"))
        if pairs is not None:
            pairs.write(
                dump(
                    {
                        "ordinal": n,
                        "id": rec["id"],
                        "sha256": rec["sha256"],
                        "bytes": row["bytes"],
                        "original_label": rec["original_label"],
                        "reviewed_label": rec["reviewed_label"],
                        "previous": view(old),
                        "candidate": view(row),
                    }
                )
                + b"\n"
            )
    return {
        "schema": "secvec.enforcement.v1",
        "tool_sha256": stable(
            {
                name: file_sha(Path(__file__).with_name(name))
                for name in (
                    "enforcement.py",
                    "score.py",
                    "corpus.py",
                    "bench_metrics.py",
                )
            }
        ),
        "dataset": desc,
        "previous": previous,
        "candidate": current,
        "metrics": metrics.report(),
    }


def options():
    p = argparse.ArgumentParser(description=__doc__)
    p.set_defaults(mode="http")
    p.add_argument("benchmark", choices=("B07", "B08", "B09", "B10"))
    ds = p.add_mutually_exclusive_group(required=True)
    ds.add_argument("--corpus", type=Path)
    ds.add_argument("--framed", type=Path)
    p.add_argument("--dataset")
    p.add_argument("--positive-label", choices=sorted(LABELS))
    p.add_argument("--negative-label", choices=sorted(LABELS), default="benign")
    for key in ("labels", "freeze", "pairs"):
        p.add_argument("--" + key, type=Path)
    for key in ("rows", "previous", "out", "config", "previous-config"):
        p.add_argument("--" + key, type=Path, required=True)
    p.add_argument("--revision", required=True)
    p.add_argument("--previous-revision", required=True)
    return p


if __name__ == "__main__":
    os.umask(0o077)
    args = options().parse_args()
    with ExitStack() as stack:
        out = stack.enter_context(score.publish(args.out))
        pairs = stack.enter_context(score.publish(args.pairs)) if args.pairs else None
        out.write(dump(assess(args, pairs)) + b"\n")
