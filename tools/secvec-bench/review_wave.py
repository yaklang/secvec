"""Import independent, byte-referenced reviews against a private pinned roster.

Keep the roster and any fitting grants with the data owner. Only blinded tasks
go to reviewers. Run this once with all returned JSONL shards. Repeating an ID
quarantines every occurrence, including across files. Run again into a new
directory after resolving conflicts. A review alone never grants training.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import tempfile
from collections import defaultdict
from pathlib import Path

LABELS = (
    "attack",
    "benign",
    "protocol_anomaly",
    "business_anomaly",
    "ambiguous",
    "unknown",
)
FAMILIES = (
    "AtkSQLi",
    "AtkXSS",
    "AtkCMDi",
    "AtkPathTraversal",
    "AtkSSTI",
    "AtkSSRF",
    "AtkDeserialization",
    "AtkJNDI",
    "AtkXXE",
    "AtkCodeWebShell",
    "AtkNoSQLiLDAPi",
    "AtkCRLF",
    "AtkOpenRedirect",
    "AtkAuthTamper",
    "AtkPromptInjection",
    "ReconScannerProbe",
    "SuspiciousObfuscation",
    "other",
)
BASES = (
    "direct_semantics",
    "contextual_evidence",
    "protocol_evidence",
    "business_evidence",
    "insufficient_context",
)
RELEVANCE = ("active", "contextual", "none", "unclear")
REQUIRED = {
    "sample_id",
    "sha256",
    "reviewed_label",
    "attack_family",
    "secondary_families",
    "content_type",
    "security_relevance",
    "evidence_intervals",
    "confidence",
    "ambiguity_reason",
    "review_basis",
    "annotator_version",
}
OPTIONAL = {
    "training_eligible",
    "field_ids",
    "relevant_field_ids",
    "field_reviews",
    "rationale",
}
FIELD_KEYS = {
    "field_id",
    "reviewed_label",
    "attack_family",
    "evidence_intervals",
    "confidence",
    "review_basis",
}
ID = re.compile(r"[A-Za-z0-9_.-]{1,128}")
DIGEST = re.compile(r"[0-9a-f]{64}")


def check(valid, reason):
    if not valid:
        raise ValueError(reason)


def serialized(row):
    return json.dumps(
        row, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    ).encode()


def fingerprint(row):
    return hashlib.sha256(serialized(row)).hexdigest()


def unique(pairs):
    out = {}
    for key, value in pairs:
        check(key not in out, "duplicate JSON key")
        out[key] = value
    return out


def read_rows(path, pin=None):
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        for line, data in enumerate(file, 1):
            digest.update(data)
            try:
                row = json.loads(data.decode("utf-8"), object_pairs_hook=unique)
                check(type(row) is dict, "expected object")
                serialized(row)  # Reject nonfinite numbers and lone surrogates.
            except (UnicodeError, ValueError, RecursionError):
                raise ValueError(f"invalid JSONL at line {line}") from None
            yield line, row
    if pin is not None:
        check(digest.hexdigest() == pin, "file pin mismatch")


def identifier(value):
    return isinstance(value, str) and ID.fullmatch(value)


def is_digest(value):
    return isinstance(value, str) and DIGEST.fullmatch(value)


def ids(values):
    check(type(values) is list and all(map(identifier, values)), "invalid ID list")
    check(len(set(values)) == len(values), "repeated ID in list")
    return set(values)


def bounds(a, b, length, empty=False):
    return (
        type(a) is int and type(b) is int and 0 <= a <= b <= length and (empty or a < b)
    )


def index_roster(rows):
    roster, seen, groups = {}, set(), {}
    for r in rows:
        sid = r.get("sample_id")
        check(identifier(sid) and sid not in roster, "invalid or duplicate roster ID")
        part = r.get("partition")
        check(part in ("training", "development"), "protected partition")
        check(
            identifier(r.get("group")) and groups.setdefault(r["group"], part) == part,
            "cross-role group",
        )
        check(
            is_digest(r.get("sha256")) and r["sha256"] not in seen,
            "duplicate or invalid raw digest",
        )
        seen.add(r["sha256"])
        check(r.get("input_type") in ("payload", "http"), "unknown input")
        check(
            type(r.get("raw_length")) is int and r["raw_length"] > 0,
            "invalid raw length",
        )
        fields = {}
        check(type(r.get("fields")) is list, "missing roster fields")
        for f in r["fields"]:
            check(type(f) is dict and r["input_type"] == "http", "unexpected field")
            fid = f.get("field_id")
            check(
                identifier(fid) and fid not in fields, "invalid or duplicate field ID"
            )
            check(
                bounds(f.get("start"), f.get("end"), r["raw_length"], True),
                "bad field bounds",
            )
            check(is_digest(f.get("sha256")), "bad field digest")
            fields[fid] = f
        roster[sid] = (r, fields)
    check(roster, "empty roster")
    return roster


def validate_semantics(row):
    label, family = row["reviewed_label"], row["attack_family"]
    check(label in LABELS, "bad label")
    check(
        family in FAMILIES if label == "attack" else family is None,
        "inconsistent family",
    )
    confidence = row["confidence"]
    check(
        type(confidence) in (float, int)
        and 0 <= confidence <= 1
        and math.isfinite(confidence),
        "bad confidence",
    )
    check(
        type(row.get("training_eligible", False)) is bool, "eligibility must be boolean"
    )
    basis = row["review_basis"]
    check(basis in BASES, "unsupported evidence basis")
    if basis == "insufficient_context":
        check(label in ("ambiguous", "unknown"), "insufficient evidence")


def intervals(row, length, fields, relevant):
    spans = row["evidence_intervals"]
    check(type(spans) is list, "expected evidence array")
    covered = set()
    for span in spans:
        check(
            type(span) is dict and set(span) == {"start", "end", "field_id"},
            "invalid span",
        )
        a, b, fid = span["start"], span["end"], span["field_id"]
        check(bounds(a, b, length), "evidence outside raw bytes")
        if fid is not None:
            check(identifier(fid) and fid in relevant, "evidence field not selected")
            f = fields[fid]
            check(f["start"] <= a and b <= f["end"], "evidence outside selected field")
            covered.add(fid)
    check(covered == relevant, "field without evidence")
    check(row["reviewed_label"] != "attack" or spans, "attack without byte evidence")


def validate(row, roster):
    check(
        REQUIRED <= row.keys() <= REQUIRED | OPTIONAL,
        "unexpected or missing review keys",
    )
    r, fields = roster
    check(row["sha256"] == r["sha256"], "raw digest mismatch")
    validate_semantics(row)
    check(
        identifier(row["annotator_version"]) and identifier(row["content_type"]),
        "missing version or content type",
    )
    label = row["reviewed_label"]
    reason = row["ambiguity_reason"]
    check(reason is None or isinstance(reason, str), "invalid ambiguity reason")
    if label in ("ambiguous", "unknown"):
        check(reason and reason.strip(), "unresolved review needs a reason")
    check(isinstance(row.get("rationale", ""), str), "invalid rationale")
    check(row["security_relevance"] in RELEVANCE, "invalid relevance")
    check(
        label != "attack" or row["security_relevance"] == "active",
        "inconsistent attack relevance",
    )
    check(
        label != "benign" or row["security_relevance"] != "active",
        "inconsistent benign relevance",
    )
    secondary = ids(row["secondary_families"])
    check(
        secondary <= set(FAMILIES) and row["attack_family"] not in secondary,
        "invalid secondary family",
    )
    check(label == "attack" or not secondary, "unexpected attack family")
    check("field_ids" in row or "relevant_field_ids" in row, "missing field selection")
    selected = ids(row.get("relevant_field_ids", row.get("field_ids")))
    check(selected <= fields.keys(), "unknown field")
    if "field_ids" in row:
        check(ids(row["field_ids"]) == selected, "conflicting field selection")
    intervals(row, r["raw_length"], fields, selected)
    check(type(row.get("field_reviews", [])) is list, "expected field reviews")
    seen = set()
    for f in row.get("field_reviews", []):
        check(
            type(f) is dict
            and FIELD_KEYS <= f.keys() <= FIELD_KEYS | {"training_eligible"},
            "bad field review",
        )
        fid = f["field_id"]
        check(
            identifier(fid) and fid in selected and fid not in seen,
            "invalid field review target",
        )
        seen.add(fid)
        validate_semantics(f)
        intervals(f, r["raw_length"], fields, {fid})
        check(
            all(s["field_id"] == fid for s in f["evidence_intervals"]),
            "mixed field evidence",
        )
        check(
            label != "benign" or f["reviewed_label"] != "attack",
            "conflicting request and field",
        )


def grants(rows, roster):
    allowed = {}
    for row in rows:
        check(
            set(row)
            == {"sample_id", "sha256", "review_sha256", "field_ids", "approve_sample"},
            "bad grant",
        )
        sid = row["sample_id"]
        check(
            identifier(sid) and sid in roster and sid not in allowed,
            "unknown or repeated grant",
        )
        r, fields = roster[sid]
        check(
            r["partition"] == "training" and row["sha256"] == r["sha256"],
            "grant outside training",
        )
        check(
            is_digest(row["review_sha256"]) and type(row["approve_sample"]) is bool,
            "invalid grant",
        )
        check(ids(row["field_ids"]) <= fields.keys(), "grant for unknown field")
        allowed[sid] = row
    return allowed


def permits(review):
    return (
        review.get("training_eligible") is True
        and review["reviewed_label"] in ("attack", "benign")
        and review["attack_family"] != "other"
        and not review.get("ambiguity_reason")
        and review.get("security_relevance") != "unclear"
        and review["confidence"] >= 0.9
    )


def reconcile(roster, files, approvals):
    ballots = defaultdict(list)
    out = {
        name: [] for name in ("reviews", "conflicts", "missing", "authorized", "fields")
    }
    for i, path in enumerate(files):
        for line, row in read_rows(path):
            sid = row.get("sample_id")
            check(identifier(sid) and sid in roster, "unbound result ID")
            ballots[sid].append((i, line, row))
    for sid, (r, fields) in roster.items():
        rows = ballots[sid]
        if not rows:
            out["missing"].append({"sample_id": sid})
            continue
        reason = None
        if len(rows) > 1:
            reason = (
                "duplicate"
                if len({fingerprint(x[2]) for x in rows}) == 1
                else "conflicting ballots"
            )
        else:
            review = rows[0][2]
            try:
                validate(review, roster[sid])
            except ValueError as err:
                reason = str(err)
        if reason:
            out["conflicts"].append(
                {
                    "sample_id": sid,
                    "reason": reason,
                    "submissions": [
                        {"file": i, "line": line, "sha256": fingerprint(row)}
                        for i, line, row in rows
                    ],
                }
            )
            continue
        digest = fingerprint(review)
        grant = approvals.get(sid)
        if grant:
            check(grant["review_sha256"] == digest, "grant does not match review")
        item = {
            "sample_id": sid,
            "sha256": r["sha256"],
            "partition": r["partition"],
            "review_sha256": digest,
        }
        disagreement = (
            r.get("source_label") in ("attack", "benign")
            and review["reviewed_label"] not in ("unknown", "ambiguous")
            and r["source_label"] != review["reviewed_label"]
            or review["reviewed_label"] == "attack"
            and r.get("source_family") not in (None, review["attack_family"])
        )
        if disagreement:
            out["conflicts"].append(dict(**item, reason="source disagreement"))
        ok = bool(
            grant
            and r.get("may_fit") is True
            and r["partition"] == "training"
            and not disagreement
            and permits(review)
        )
        approved = bool(ok and grant["approve_sample"])
        out["reviews"].append(dict(**item, review=review, training_eligible=approved))
        if approved:
            out["authorized"].append(
                dict(
                    **item,
                    target="sample",
                    label=review["reviewed_label"],
                    family=review["attack_family"],
                )
            )
        for f in review.get("field_reviews", []):
            fid = f["field_id"]
            field = fields[fid]
            index = field.get("secvec_field_index")
            field_ok = bool(
                ok
                and fid in grant["field_ids"]
                and permits(f)
                and field.get("verified") is True
                and type(index) is int
                and index >= 0
            )
            entry = dict(
                **item,
                target="field",
                field_id=fid,
                field_sha256=field["sha256"],
                index=index,
                label=f["reviewed_label"],
                family=f["attack_family"],
                evidence_intervals=f["evidence_intervals"],
            )
            out["fields"].append(dict(**entry, training_eligible=field_ok))
            if field_ok:
                out["authorized"].append(entry)
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--roster", type=Path, required=True)
    ap.add_argument("--roster-sha256", required=True)
    ap.add_argument("--grants", type=Path)
    ap.add_argument("--grants-sha256")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("reviews", nargs="+", type=Path)
    args = ap.parse_args(argv)
    check(
        bool(args.grants) == bool(args.grants_sha256),
        "grant file and pin must be paired",
    )
    roster = index_roster(r for _, r in read_rows(args.roster, args.roster_sha256))
    allowed = (
        grants((r for _, r in read_rows(args.grants, args.grants_sha256)), roster)
        if args.grants
        else {}
    )
    results = reconcile(roster, args.reviews, allowed)
    check(not args.out.exists() and not args.out.is_symlink(), "output already exists")
    with tempfile.TemporaryDirectory(dir=args.out.parent) as folder:
        manifest = {
            "schema": "secvec.review.import.v1",
            "roster": args.roster_sha256,
            "grants": args.grants_sha256,
            "files": {},
        }
        for key, rows in results.items():
            data = b"".join(serialized(row) + b"\n" for row in rows)
            (Path(folder) / (key + ".jsonl")).write_bytes(data)
            manifest["files"][key] = {
                "rows": len(rows),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        (Path(folder) / "manifest.json").write_bytes(serialized(manifest) + b"\n")
        os.rename(folder, args.out)
    return {k: len(v) for k, v in results.items()}


if __name__ == "__main__":
    print(json.dumps(main(), sort_keys=True))
