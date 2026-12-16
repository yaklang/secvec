"""Decision, coverage and evidence metrics for offline, ordered replay rows."""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from itertools import groupby

from corpus import stable

BUDGET_OR_CODING_ISSUES = (
    (1 << 11)
    | (1 << 12)
    | (1 << 13)
    | (1 << 14)
    | (1 << 15)
    | (1 << 16)
    | (1 << 18)
    | (1 << 19)
    | (1 << 20)
)
FRAMING_OR_CAPTURE_ISSUES = (
    (1 << 0)
    | (1 << 1)
    | (1 << 2)
    | (1 << 3)
    | (1 << 4)
    | (1 << 5)
    | (1 << 7)
    | (1 << 8)
    | (1 << 10)
    | (1 << 17)
)


def budget_or_coding_issue(issues):
    return bool(issues & BUDGET_OR_CODING_ISSUES)


def protocol_or_container_issue(issues):
    corrupt_coding = bool(issues & (1 << 6)) and not bool(issues & (1 << 18))
    malformed_json = bool(issues & (1 << 9)) and not bool(issues & (1 << 19))
    return bool(issues & FRAMING_OR_CAPTURE_ISSUES) or corrupt_coding or malformed_json


def ratio(n, d):
    return n / d if d else None


def estimate(n, d):
    """Wilson score intervals describe rows. Derived variants are correlated."""
    result = {"n": n, "denominator": d, "rate": ratio(n, d)}
    if d:
        z = 1.959963984540054
        p = n / d
        center = (p + z**2 / (2 * d)) / (1 + z**2 / d)
        delta = z * math.sqrt((p * (1 - p) + z**2 / (4 * d)) / d) / (1 + z**2 / d)
        result["wilson95"] = [max(0.0, center - delta), min(1.0, center + delta)]
    return result


class ScoreRanking:
    """Empirical ranking of a named [0,1] score. Equal scores move together.

    Include available scores even for reviews and incomplete inputs. A score
    crossing a cut does not count as a detector alert. The sweep describes
    this panel only. Choose deployment thresholds on separate calibration
    data and validate them on independent traffic.
    """

    def __init__(self, name):
        self.name = name
        self.counts = defaultdict(lambda: [0, 0])
        self.missing = [0, 0]
        self.n = [0, 0]

    def add(self, y, score):
        if type(y) not in (int, bool) or y not in (0, 1):
            raise ValueError("binary label required")
        if score is None:
            self.missing[y] += 1
            return
        if type(score) not in (int, float) or not 0 <= score <= 1:
            raise ValueError("expected a finite score in [0, 1]")
        self.counts[score][y] += 1
        self.n[y] += 1

    def report(self):
        neg, pos = self.n
        total = neg + pos
        rc = (0.90, 0.95, 0.99)
        # Integer budgets prevent rounding up a small fractional allowance.
        limits = (100, 1000, 2000, 10000, 100000)
        by_fp = {d: (0, 0, None) for d in limits}
        areas = {d: 0.0 for d in limits}
        by_tp = {}
        fixed = (0.1, 0.25, 0.5, 0.75, 0.9, 0.95, 0.99, 0.999)
        cuts = {x: (0, 0, x) for x in fixed}
        quantiles = [{}, {}]
        bins = [[0, 0, 0.0] for _ in range(10)]
        tp = fp = twice_auc = 0
        tied_mass = largest = 0
        ap = loss = 0.0
        for score in sorted(self.counts, reverse=True):
            n, p = self.counts[score]
            tied_mass += (n + p) ** 2
            largest = max(largest, n + p)
            # Integrate the ROC segment in counts. Only area uses linear
            # interpolation within ties. The integer operating points below
            # never select part of a tie or round a fractional budget up.
            if n:
                for d in limits:
                    left = neg - fp * d
                    if left <= 0:
                        break
                    width = min(n, left / d)
                    areas[d] += width * (tp + 0.5 * p * width / n)
            # Each positive wins against all lower negatives and half of ties.
            twice_auc += p * (2 * (neg - fp) - n)
            tp += p
            fp += n
            ap += p * (tp / (tp + fp))
            loss += p * (1 - score) ** 2 + n * score**2
            b = bins[min(9, int(10 * score))]
            b[0] += p + n
            b[1] += p
            b[2] += (p + n) * score
            for i, count in enumerate((fp, tp)):
                for q in (1, 10, 50, 90, 99):
                    if str(q) not in quantiles[i] and count * 100 > (100 - q) * self.n[i]:
                        quantiles[i][str(q)] = score
            for x in fixed:
                if score >= x:
                    cuts[x] = (tp, fp, x)
            for d in limits:
                if fp * d <= neg and tp > by_fp[d][0]:
                    by_fp[d] = (tp, fp, score)
            for c in rc:
                if tp * 100 >= round(c * 100) * pos and c not in by_tp:
                    by_tp[c] = (tp, fp, score)

        def point(hits, false, threshold):
            return {
                "threshold": threshold,
                "recall": estimate(hits, pos),
                "fpr": estimate(false, neg),
                "precision": estimate(hits, hits + false),
            }

        def partial(d):
            # McClish standardization maps random ranking to 0.5.
            cap = 1 / d
            value = areas[d] / (pos * neg)
            chance = 0.5 * cap**2
            return {
                "max_fpr": cap,
                "max_fp": neg // d,
                "area": value,
                "standardized": 0.5 * (1 + (value - chance) / (cap - chance)),
            }

        return {
            "score": self.name,
            "scope": "scored binary labels, including available review and incomplete scores",
            "rule": "score >= threshold, null threshold selects nothing",
            "uncertainty": (
                "Row Wilson intervals describe counts only. Swept thresholds are selected on "
                "this panel. Duplicates and related variants are not independent trials."
            ),
            "scored": {"benign": neg, "attack": pos},
            "missing": {"benign": self.missing[0], "attack": self.missing[1]},
            "distinct_scores": len(self.counts),
            "largest_tie": largest,
            "effective_score_levels": ratio(total * total, tied_mass),
            "endpoint_counts": {
                "zero": sum(self.counts.get(0, ())),
                "one": sum(self.counts.get(1, ())),
            },
            "roc_auc": ratio(twice_auc, 2 * pos * neg),
            "partial_roc_auc": [partial(d) for d in limits] if neg and pos else [],
            "pr_auc_average_precision": ratio(ap, pos) if neg else None,
            "score_interpretation": (
                "Brier and ECE are diagnostics on the supplied scores. "
                "They do not establish calibrated attack probabilities. "
                "Partial ROC areas interpolate within ties, operating points do not."
            ),
            "brier": ratio(loss, total),
            "ece10": ratio(sum(abs(p - s) for _, p, s in bins), total),
            "percentiles": {"benign": quantiles[0], "attack": quantiles[1]},
            "fpr_resolution": ratio(1, neg),
            "iid_zero_fp_upper95_if_fixed": -math.expm1(math.log(0.05) / neg) if neg else None,
            "fixed_cuts": [point(*v) for v in cuts.values()],
            "empirical_recall_at_fpr": [
                {"target": 1 / d, "max_fp": neg // d, **point(*by_fp[d])}
                for d in limits
            ] if neg and pos else [],
            "empirical_fpr_at_recall": [
                {"target": c, **point(*by_tp[c])} for c in rc
            ] if neg and pos else [],
        }


def validate(row, ordinal):
    for key in ("alert", "review", "incomplete"):
        if type(row.get(key)) is not bool:
            raise ValueError(f"invalid {key} at row {ordinal}")
    if row["alert"] and row["review"]:
        raise ValueError(f"simultaneous alert and review at row {ordinal}")
    for key in (
        "bytes",
        "issues",
        "review_reasons",
        "policy_violation",
        "payload_bytes",
        "fields",
        "k",
        "scored_values",
        "request_trees",
        "value_trees",
        "review_trees",
        "review_fields",
        "omitted",
    ):
        if key in row and (type(row[key]) is not int or row[key] < 0):
            raise ValueError(f"invalid {key} at row {ordinal}")
    for key in ("score", "credibility", "classifier_score"):
        if key in row and (type(row[key]) not in (int, float) or not math.isfinite(row[key])):
            raise ValueError(f"invalid {key} at row {ordinal}")
    if "review_reasons" in row:
        mask = row["review_reasons"]
        if mask >= 1 << 16 or bool(mask) != row["review"]:
            raise ValueError(f"inconsistent review reasons at row {ordinal}")
    if "fields" in row and row.get("k", 0) > row["fields"]:
        raise ValueError(f"more retained than input fields at row {ordinal}")
    if row.get("mode") == "payload":
        evidence = row.get("evidence", [])
        if not isinstance(evidence, list) or any(not isinstance(item, dict) for item in evidence):
            raise ValueError(f"invalid payload evidence at row {ordinal}")
        for item in evidence:
            if "localized" in item and type(item["localized"]) is not bool:
                raise ValueError(f"invalid payload localization flag at row {ordinal}")
            start, end = item.get("byte_start"), item.get("byte_end")
            if type(start) is not int or type(end) is not int or not 0 <= start < end <= row["bytes"]:
                raise ValueError(f"invalid payload evidence span at row {ordinal}")
    for key in ("interrupted", "base_alert", "protocol_anomaly", "detected"):
        if key in row and type(row[key]) is not bool:
            raise ValueError(f"invalid {key} at row {ordinal}")


def disposition(row):
    if row["alert"]:
        return "alert"
    if row["review"]:
        return "review"
    if row.get("protocol_anomaly") and row.get("interrupted", True):
        return "protocol_only"
    if row.get("policy_violation"):
        return "policy_only"
    if row.get("interrupted"):
        return "other_rejection"
    return "incomplete" if row["incomplete"] else "pass"


def signal_counts(row):
    action = disposition(row)
    bad = row["incomplete"]
    issues = row.get("issues", 0)
    coverage = bool(row.get("protocol_anomaly"))
    policy = bool(row.get("policy_violation"))
    return {
        "rows": 1,
        "complete": int(not bad),
        "incomplete": int(bad),
        "protocol_or_container_incomplete": int(
            bad and (coverage or protocol_or_container_issue(issues))
        ),
        "budget_or_coding_incomplete": int(bad and budget_or_coding_issue(issues)),
        "alert": int(row["alert"]),
        "complete_alert": int(row["alert"] and not bad),
        "review": int(row["review"]),
        "complete_review": int(row["review"] and not bad),
        "alert_or_review": int(row["alert"] or row["review"]),
        "incomplete_review": int(row["review"] and bad),
        "policy_violation": int(policy),
        "alert_and_policy": int(row["alert"] and policy),
        "alert_or_policy": int(row["alert"] or policy),
        "policy_without_alert": int(policy and not row["alert"]),
        "protocol_anomaly": int(coverage),
        "interrupted": int(bool(row.get("interrupted"))),
        "classifier_detected": int(bool(row.get("detected"))),
        "classifier_rows": int("detected" in row),
        "non_pass": int(action != "pass"),
        "review_or_incomplete_nonalert": int(row["review"] or bad and not row["alert"]),
        "bytes": row["bytes"],
        "complete_bytes": row["bytes"] if not bad else 0,
        "payload_bytes": row.get("payload_bytes", 0),
        "complete_payload_bytes": 0 if bad else row.get("payload_bytes", 0),
        "fields": row.get("fields", 0),
        "retained": row.get("k", 0),
        "omitted": row.get("omitted", 0),
        "scored_values": row.get("scored_values", 0),
        "request_trees": row.get("request_trees", 0),
        "value_trees": row.get("value_trees", 0),
        "review_trees": row.get("review_trees", 0),
        "review_fields": row.get("review_fields", 0),
    }


def selector(field):
    return field["location"], field["name"], field["occurrence"]


def boxes(row, key):
    fields = row.get(key)
    if not isinstance(fields, list) or any(not isinstance(r, dict) for r in fields):
        raise ValueError(f"invalid {key} list")
    indexed = {}
    indices = set()
    for r in fields:
        if "name" not in r:
            raise ValueError("field selection requires trusted replays with -field-names")
        if not {"location", "occurrence", "index", "rank"} <= r.keys():
            raise ValueError("incomplete field metadata")
        if r.get("component") not in ("value", "name", "pair"):
            raise ValueError("field selection needs observed component name, value, or pair")
        k = (*selector(r), r["component"])
        if not isinstance(k[0], str) or not isinstance(k[1], str) or type(k[2]) is not int or k[2] < 0:
            raise ValueError("invalid location/name/occurrence selector")
        if type(r["rank"]) is not int or r["rank"] < 0 or type(r["index"]) is not int or r["index"] < 0:
            raise ValueError("invalid field rank or index")
        for member in ("broken", "truncated"):
            if member in r and type(r[member]) is not bool:
                raise ValueError("invalid retained field coverage")
        if k in indexed or r["index"] in indices:
            raise ValueError("duplicate field identity")
        indices.add(r["index"])
        indexed[k] = r
    return indexed


def match_fields(rec, row, raw):
    if "retained" not in row:
        raise ValueError("selection requires retained fields")
    chosen = boxes(row, "retained")
    if sorted(f["rank"] for f in chosen.values()) != list(range(1, len(chosen) + 1)):
        raise ValueError("expected contiguous ranks starting at one")
    if row.get("k", len(chosen)) != len(chosen):
        raise ValueError("retained fields disagree with K")
    all_fields = None
    if "candidates" in row:
        all_fields = boxes(row, "candidates")
        if {k: v for k, v in all_fields.items() if v["rank"]} != chosen:
            raise ValueError("candidate and retained fields disagree")
    evidence = row.get("evidence")
    matches = []
    for f in rec["field_annotations"]:
        if "selector" not in f:
            # Unmapped evidence stays in the request and field denominators.
            if f["evidence"]:
                matches.append(
                    {
                        "role": f["role"],
                        "evidence": True,
                        "unmapped": True,
                        "rank": 0,
                        "usable_rank": 0,
                        "identity": None,
                        "available": None,
                        "localized": False,
                        "partial": False,
                        "expected_depth": f["encoding_depth"],
                        "retained_depth": None,
                    }
                )
            continue
        loc, name, occurrence = selector(f["selector"])
        if f["role"] == "json_key":
            # HTTPRegion carries the original JSON key spelling, including escapes.
            name = raw[f["raw_start"] : f["raw_end"]].decode("utf8")
        key = (loc, name, occurrence)
        needed = "name" if f["role"].endswith(("_key", "_name")) else "value"
        possible = all_fields if all_fields is not None else chosen
        same = [v for k, v in possible.items() if k[:3] == key]
        relevant = [v for v in same if v["component"] in ("pair", needed)]
        ranked = [v for v in relevant if v["rank"]]
        hit = min(ranked, key=lambda x: x["rank"]) if ranked else None
        usable = min((v["rank"] for v in ranked if not v.get("truncated") and not v.get("broken")), default=0)
        localized = bool(
            row["alert"]
            and isinstance(evidence, dict)
            and any(
                v["index"] == evidence.get("index") and v["location"] == evidence.get("location")
                for v in relevant
            )
        )
        matches.append(
            {
                "role": f["role"],
                "evidence": f["evidence"],
                "rank": hit["rank"] if hit else 0,
                "usable_rank": usable,
                "identity": bool(same) if all_fields is not None else None,
                "available": bool(relevant) if all_fields is not None else None,
                "localized": localized,
                "partial": bool(hit and (hit.get("truncated") or hit.get("broken"))),
                "expected_depth": f["encoding_depth"],
                "retained_depth": hit.get("layers") if hit else None,
            }
        )
    return matches


class Selection:
    def __init__(self, ranks):
        self.ranks = ranks
        self.data = defaultdict(Counter)

    def add(self, matches):
        for is_evidence, items in groupby(
            sorted(matches, key=lambda x: x["evidence"]), key=lambda x: x["evidence"]
        ):
            entries = list(items)
            # Controls have an annotated focus. Only known evidence contributes to Recall@K.
            c = self.data["evidence" if is_evidence else "control_focus"]
            positive = [m for m in entries if m["rank"]]
            c["requests"] += 1
            c["found"] += int(bool(positive))
            c["fields"] += len(entries)
            c["found_fields"] += len(positive)
            c["usable_fields"] += sum(bool(m["usable_rank"]) for m in entries)
            c["usable_requests"] += int(any(m["usable_rank"] for m in entries))
            c["alert_localized"] += int(any(m["localized"] for m in entries))
            for m in entries:
                c["unmapped"] += int(m.get("unmapped", False))
                if m["available"] is not None:
                    c["candidate_fields"] += 1
                    c["identity_extracted"] += int(m["identity"])
                    c["wrong_component"] += int(m["identity"] and not m["available"])
                    c["partial_retained"] += int(m["partial"])
                    c["extracted"] += int(m["available"])
                    c["ranking_miss"] += int(m["available"] and not m["rank"])
                if m["retained_depth"] is not None:
                    c["depth_observed"] += 1
                    c["depth_equal"] += int(m["retained_depth"] == m["expected_depth"])
            for k in self.ranks:
                count = sum(m["rank"] <= k for m in positive)
                c[f"at_{k}"] += int(count > 0)
                c[f"fields_at_{k}"] += count
                usable = sum(0 < m["usable_rank"] <= k for m in entries)
                c[f"usable_at_{k}"] += int(bool(usable))
                c[f"usable_fields_at_{k}"] += usable

    def results(self):
        out = {}
        for name, c in self.data.items():
            out[name] = {
                "counts": dict(c),
                "selected_request_rate": estimate(c["found"], c["requests"]),
                "selected_field_rate": estimate(c["found_fields"], c["fields"]),
                "extracted_rate": estimate(c["extracted"], c["candidate_fields"]),
                "usable_request_at_k": {
                    str(k): estimate(c[f"usable_at_{k}"], c["requests"]) for k in self.ranks
                },
                "usable_field_at_k": {
                    str(k): estimate(c[f"usable_fields_at_{k}"], c["fields"]) for k in self.ranks
                },
                "request_at_k": {str(k): estimate(c[f"at_{k}"], c["requests"]) for k in self.ranks},
                "field_at_k": {str(k): estimate(c[f"fields_at_{k}"], c["fields"]) for k in self.ranks},
            }
        return out


def bucket(n):
    return "0" if n == 0 else f"{1 << (n.bit_length() - 1)}..{(1 << n.bit_length()) - 1}"


def groups(rec, row):
    for k in ("source_group", "application_group", "expected_coverage", "label_confidence"):
        yield k, str(rec.get(k, "unspecified"))
    meta = rec.get("metadata", {})
    for k in (
        "genre",
        "variant",
        "extra_query_pairs",
        "family",
        "origin_kind",
        "review_type",
        "rule_family",
        "paranoia_level",
        "source_family",
    ):
        if k in meta:
            yield k, str(meta[k])
    for k in ("bytes", "fields", "k"):
        if k in row:
            yield k + "_bucket", bucket(row[k])
    for role in sorted({f["role"] for f in rec["field_annotations"]}):
        yield "role", role
    for depth in sorted({f["encoding_depth"] for f in rec["field_annotations"]}):
        yield "depth", str(depth)


def summarize(count):
    return {
        "counts": dict(count),
        "alert_rate": estimate(count["alert"], count["rows"]),
        "review_rate": estimate(count["review"], count["rows"]),
        "complete_rate": estimate(count["complete"], count["rows"]),
        "complete_bytes_rate": ratio(count["complete_bytes"], count["bytes"]),
    }


class Scores:
    def __init__(self, ranks, paired=False):
        self.total = Counter()
        self.labels = defaultdict(Counter)
        self.groups = defaultdict(lambda: defaultdict(lambda: defaultdict(Counter)))
        self.actions = defaultdict(Counter)
        self.coverage = Counter()
        self.causes = Counter()
        self.review_masks = defaultdict(Counter)
        self.selection = Selection(ranks)
        self.rank_role = defaultdict(lambda: Selection(ranks))
        self.rank_label = defaultdict(lambda: Selection(ranks))
        self.paired = paired
        self.pairs = defaultdict(list)
        self.family = Counter()
        self.payload = Counter()
        self.positive_projection = Counter()
        self.rankings = {
            "score": ScoreRanking("payload_risk"),
            "classifier_score": ScoreRanking("payload_classifier"),
        }

    def add(self, rec, row, matches):
        counts = signal_counts(row)
        self.total.update(counts)
        label = rec["reviewed_label"]
        self.labels[label].update(counts)
        if row.get("mode") == "payload" and label in ("attack", "benign"):
            for key, ranking in self.rankings.items():
                ranking.add(label == "attack", row.get(key) if row.get("segments", 1) else None)
        self.actions[label][disposition(row)] += 1
        if row["review"]:
            # Preserve simultaneous reasons as one combination. Older
            # replays and other engines may not expose a reason mask.
            self.review_masks[label][str(row.get("review_reasons", "unrecorded"))] += 1
        if rec["y"]:
            self.positive_projection.update(counts)
        for key, value in groups(rec, row):
            group = self.groups[key]
            if len(group) >= 4096 and value not in group:
                raise ValueError(f"too many groups for {key}")
            group[value][label].update(counts)
        expectation = rec.get("expected_coverage")
        if expectation in ("complete", "trusted_decoded"):
            self.coverage["complete_expected"] += 1
            self.coverage["unexpected_gap"] += int(row["incomplete"])
        elif expectation in ("partial", "input_missing", "decode_limit", "unsupported"):
            self.coverage["gap_expected"] += 1
            self.coverage["unreported_gap"] += int(not row["incomplete"])
        bits = row.get("issues", 0)
        if bits.bit_length() > 64:
            raise ValueError("unexpected issue bit mask")
        while bits:
            bit = bits & -bits
            self.causes[str(bit)] += 1
            bits ^= bit
        expected = rec.get("metadata", {}).get("family")
        if label == "attack" and expected is not None and "family" in row:
            self.family["known"] += 1
            self.family["alert_correct"] += int(row["alert"] and row["family"] == expected)
            self.family["detected_correct"] += int(
                row.get("detected", False) and row.get("classifier_family", row["family"]) == expected
            )
        if rec.get("input_type") == "payload":
            spans = [(f["raw_start"], f["raw_end"]) for f in rec["field_annotations"] if f["evidence"]]
            if spans:
                self.payload["requests"] += 1
                locations = [
                    (e["byte_start"], e["byte_end"])
                    for e in row.get("evidence") or ()
                    if e.get("localized", True)
                ]
                matched = sum(any(start < hi and lo < end for start, end in locations) for lo, hi in spans)
                self.payload["overlapping"] += int(bool(matched))
                self.payload["alert_overlapping"] += int(bool(matched) and row["alert"])
                self.payload["spans"] += len(spans)
                self.payload["matched_spans"] += matched
        self.selection.add(matches)
        if matches:
            self.rank_label[label].add(matches)
        for role in {m["role"] for m in matches}:
            self.rank_role[role].add([m for m in matches if m["role"] == role])
        if self.paired:
            pair = rec.get("metadata", {}).get("pair_group")
            for f in rec["field_annotations"]:
                if pair is not None:
                    key = (pair, f["normalized_sha256"], label)
                    self.pairs[key].append(
                        (f["role"], f["encoding_depth"], disposition(row), row["incomplete"])
                    )

    def pair_counts(self):
        counts = Counter()
        for values in self.pairs.values():
            if len({v[0] for v in values}) > 1:
                counts["multiple_roles"] += 1
                counts["decision_varies_by_role"] += int(len({v[2] for v in values}) > 1)
                counts["coverage_varies_by_role"] += int(len({v[3] for v in values}) > 1)
            for _, rows in groupby(sorted(values), key=lambda v: v[0]):
                variants = list(rows)
                if len({v[1] for v in variants}) > 1:
                    counts["multiple_depths_same_role"] += 1
                    counts["decision_varies_by_depth"] += int(len({v[2] for v in variants}) > 1)
                    counts["coverage_varies_by_depth"] += int(len({v[3] for v in variants}) > 1)
        return dict(counts)

    def results(self):
        a = self.labels.get("attack", Counter())
        b = self.labels.get("benign", Counter())
        return {
            "overall": summarize(self.total),
            "labels": {k: summarize(v) for k, v in self.labels.items()},
            "disposition": self.actions,
            "recall": estimate(a["alert"], a["rows"]),
            "complete_alert_recall": estimate(a["complete_alert"], a["rows"]),
            "classifier_detected_recall": estimate(a["classifier_detected"], a["rows"])
            if self.total["classifier_rows"]
            else None,
            "classifier_detected_false_positive_rate": estimate(b["classifier_detected"], b["rows"])
            if self.total["classifier_rows"]
            else None,
            "payload_evidence": {
                "counts": self.payload,
                "alert_overlap_rate": estimate(self.payload["alert_overlapping"], self.payload["requests"]),
            },
            "false_positive_rate": estimate(b["alert"], b["rows"]),
            "benign_review_rate": estimate(b["review"], b["rows"]),
            "benign_complete_review_rate": estimate(b["complete_review"], b["rows"]),
            "benign_incomplete_review_rate": estimate(b["incomplete_review"], b["rows"]),
            "benign_alert_or_review_rate": estimate(b["alert_or_review"], b["rows"]),
            "benign_non_pass_rate": estimate(b["non_pass"], b["rows"]),
            "benign_review_or_incomplete_nonalert_rate": estimate(
                b["review_or_incomplete_nonalert"], b["rows"]
            ),
            "precision_known_labels": estimate(a["alert"], a["alert"] + b["alert"]),
            "raw_positive_projection": summarize(self.positive_projection),
            "coverage": dict(self.coverage),
            "issue_masks": dict(self.causes),
            "review_reason_combinations": self.review_masks,
            "family": dict(self.family),
            "score_ranking": {
                key: r.report() for key, r in self.rankings.items() if any(r.n) or any(r.missing)
            },
            "selection": self.selection.results(),
            "selection_by_role": {k: v.results() for k, v in self.rank_role.items()},
            "selection_by_label": {k: v.results() for k, v in self.rank_label.items()},
            "pairs": self.pair_counts(),
            "groups": self.groups,
        }


def projection(row, matches):
    """Keep comparisons independent of timings, values, and human-readable field names."""
    snap = {
        k: row.get(k)
        for k in (
            "alert",
            "review",
            "policy_violation",
            "protocol_anomaly",
            "interrupted",
            "incomplete",
            "issues",
            "detected",
            "base_alert",
            "signals",
            "family",
            "classifier_family",
            "classifier_score",
            "source",
            "tier",
            "score",
            "credibility",
            "fields",
            "k",
            "scored_values",
            "omitted",
            "request_trees",
            "value_trees",
            "review_trees",
            "review_fields",
            "review_reasons",
            "payload_bytes",
            "attack_rule",
            "interrupt_rule",
            "outcome",
            "resolution",
        )
        if k in row
    }
    snap["decision"] = disposition(row)
    for k in ("evidence", "retained"):
        if k in row:
            snap[k + "_sha256"] = stable(row[k])
    if matches:
        snap["selection"] = matches
    return snap
