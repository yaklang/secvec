"""Make a private, blinded development review packet or combine two independent ballots.

  python3 adjudicate.py sample --corpus dev --rows run.jsonl --out cases.jsonl
  python3 adjudicate.py merge --corpus dev --packet cases.jsonl \
    --left a.jsonl --right b.jsonl --out labels.jsonl

The optional replay selects strata only. Use -input-sha256. Each reviewer gets
only the packet, which contains base64-encoded raw inputs. Keep it private.
Each ballot is JSONL with one object per case. Required fields are case_id,
reviewer (a pseudonymous SHA-256 ID), label, basis, evidence_sha256. The last
field is a digest of the reviewer's source evidence, never of a detector verdict.
Allowed bases are source_assertion, application_schema, protocol_specification,
manual_context or insufficient. An insufficient basis requires unknown or
ambiguous with a null evidence digest. Human independence is an external
requirement. IDs distinguish ballots but do not authenticate reviewers.

The merged labels are an ordered development sidecar for score.py --labels.
The original class and projection bit stay intact. Disagreement is ambiguous.
Unselected rows keep their existing annotations. Report both original and
audited scores, and never extrapolate a stratified review to traffic prevalence.
"""

from __future__ import annotations

import argparse
import base64
import heapq
import re
from collections import Counter, defaultdict
from pathlib import Path

from bench_metrics import disposition
from corpus import LABELS, dump, file_sha, load, sha, stable
from score import check_record, dataset, publish, read_jsonl

SCHEMA = "secvec.review.v1"
BASES = (
    "source_assertion",
    "application_schema",
    "protocol_specification",
    "manual_context",
    "insufficient",
)
UNRESOLVED = ("unknown", "ambiguous")


def digest(value):
    return isinstance(value, str) and bool(re.fullmatch("[a-f0-9]{64}", value))


def audit_source(args):
    if args.corpus and load(f"{args.corpus}.manifest.json")["split"] != "development":
        raise ValueError("only development data may be adjudicated")
    desc, data = dataset(args)
    if desc["split"] != "development":
        raise ValueError("development input required")
    return desc, data


def sidecar(path):
    return Path(str(path) + ".manifest.json")


def finish(path, doc):
    with publish(sidecar(path)) as out:
        out.write(dump(dict(doc, sha256=file_sha(path))) + b"\n")


def case_id(binding, ordinal, row):
    return stable([binding, ordinal, row["id"], row["sha256"]])


def select(args):
    desc, data = audit_source(args)
    if args.quota <= 0:
        raise ValueError("supply a positive per-stratum quota")
    replay = file_sha(args.rows) if args.rows else None
    binding = stable([SCHEMA, desc, replay, args.seed])
    bins, totals = defaultdict(list), Counter()
    records = (
        zip(data, read_jsonl(args.rows), strict=True)
        if args.rows
        else ((v, None) for v in data)
    )
    for i, ((r, _), prediction) in enumerate(records):
        bucket = r["reviewed_label"]
        if prediction is not None:
            check_record(r, prediction, {}, i)
            channel = disposition(prediction)
            bucket += "/" + channel
            if prediction["incomplete"] and channel != "incomplete":
                bucket += "/incomplete"
        totals[bucket] += 1
        identifier = case_id(binding, i, r)
        item = (-int(identifier, 16), identifier, r["raw_bytes"], r["sha256"])
        if len(bins[bucket]) < args.quota:
            heapq.heappush(bins[bucket], item)
        else:
            heapq.heappushpop(bins[bucket], item)
    if not totals:
        raise ValueError("no rows to review")
    # Reviewers should not see strata or the original row order.
    selected = sorted(
        (x for bucket in bins.values() for x in bucket),
        key=lambda x: stable([x[1], "order"]),
    )
    source = Path(str(args.corpus) + ".bin") if args.corpus else args.framed
    with source.open("rb") as raw, publish(args.out) as packet:
        for _, identifier, loc, expected in selected:
            raw.seek(loc["offset"])
            b = raw.read(loc["length"])
            if len(b) != loc["length"] or sha(b) != expected:
                raise ValueError("source changed while sampling")
            packet.write(
                dump(
                    {
                        "case_id": identifier,
                        "raw_b64": base64.b64encode(b).decode("ascii"),
                    }
                )
                + b"\n"
            )
        if file_sha(source) != desc["sha256"]:
            raise ValueError("input corpus changed")
        if args.rows and replay != file_sha(args.rows):
            raise ValueError("replay changed while sampling")
    finish(
        args.out,
        {
            "schema": SCHEMA,
            "source": desc,
            "replay_sha256": replay,
            "seed": args.seed,
            "quota": args.quota,
            "eligible": totals,
            "counts": {k: len(v) for k, v in bins.items()},
            "cases": len(selected),
        },
    )


def packet_ids(path, desc):
    docs = list(read_jsonl(sidecar(path)))
    if len(docs) != 1:
        raise ValueError("invalid packet manifest")
    doc = docs[0]
    if (
        doc.get("schema") != SCHEMA
        or doc.get("source") != desc
        or doc.get("sha256") != file_sha(path)
    ):
        raise ValueError("packet/source mismatch")
    keys = {}
    for entry in read_jsonl(path):
        key = entry.get("case_id")
        if (
            set(entry) != {"case_id", "raw_b64"}
            or not digest(key)
            or key in keys
            or not isinstance(entry["raw_b64"], str)
        ):
            raise ValueError("invalid packet row")
        try:
            keys[key] = sha(base64.b64decode(entry["raw_b64"], validate=True))
        except ValueError:
            raise ValueError("invalid packet encoding") from None
    if not keys or len(keys) != doc.get("cases"):
        raise ValueError("packet cardinality")
    return keys, stable([SCHEMA, desc, doc["replay_sha256"], doc["seed"]])


def ballot(path, cases):
    votes, reviewers = {}, set()
    for entry in read_jsonl(path):
        if set(entry) != {"case_id", "reviewer", "label", "basis", "evidence_sha256"}:
            raise ValueError("unexpected ballot fields")
        key, label = entry["case_id"], entry["label"]
        if (
            not digest(key)
            or key not in cases
            or key in votes
            or not digest(entry["reviewer"])
        ):
            raise ValueError("unknown case, repeated vote or missing reviewer ID")
        if (
            not isinstance(label, str)
            or label not in LABELS
            or entry["basis"] not in BASES
        ):
            raise ValueError("unrecognized judgment")
        evidence = entry["evidence_sha256"]
        if entry["basis"] == "insufficient":
            if label not in UNRESOLVED or evidence is not None:
                raise ValueError("insufficient evidence cannot determine a class")
        elif not digest(evidence):
            raise ValueError("supply a SHA-256 reference to the independent evidence")
        reviewers.add(entry["reviewer"])
        votes[key] = entry
    if votes.keys() != cases.keys() or len(reviewers) != 1:
        raise ValueError("each ballot must cover every case under one reviewer ID")
    return reviewers.pop(), votes


def merge(args):
    desc, data = audit_source(args)
    sources = (args.packet, sidecar(args.packet), args.left, args.right)
    hashes = [file_sha(path) for path in sources]
    cases, binding = packet_ids(args.packet, desc)
    left_id, left = ballot(args.left, cases)
    right_id, right = ballot(args.right, cases)
    if left_id == right_id:
        raise ValueError("independent reviewer IDs required")
    stats = Counter()
    with publish(args.out) as out:
        for i, (r, _) in enumerate(data):
            stats["rows"] += 1
            key = case_id(binding, i, r)
            if key in cases:
                if cases.pop(key) != r["sha256"]:
                    raise ValueError("reviewed content changed")
                a, b = left[key], right[key]
                agreement = a["label"] == b["label"]
                stats["agree" if agreement else "disagree"] += 1
                r["prior_reviewed_label"] = r["reviewed_label"]
                r["prior_label_confidence"] = r["label_confidence"]
                r["reviewed_label"] = a["label"] if agreement else "ambiguous"
                r["label_confidence"] = (
                    "low" if r["reviewed_label"] in UNRESOLVED else "medium"
                )
                r["review_basis"] = "two development ballots"
                r["adjudication"] = {"case_id": key, "votes": [a, b]}
            out.write(dump(r) + b"\n")
        if cases:
            raise ValueError("the packet includes cases outside the source")
        if hashes != [file_sha(path) for path in sources]:
            raise ValueError("a review input changed")
    finish(
        args.out,
        {
            "schema": SCHEMA,
            "source": desc,
            "base_sha256": desc["sha256"],
            "base_manifest_sha256": desc.get("manifest_sha256"),
            "packet_sha256": hashes[0],
            "packet_manifest_sha256": hashes[1],
            "ballot_sha256": hashes[2:],
            "counts": stats,
        },
    )


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    actions = parser.add_subparsers(required=True)
    for name, fn in (("sample", select), ("merge", merge)):
        p = actions.add_parser(name)
        p.set_defaults(action=fn, benchmark="B08")
        group = p.add_mutually_exclusive_group(required=True)
        group.add_argument("--corpus", type=Path)
        group.add_argument("--framed", type=Path)
        p.add_argument("--labels", type=Path)
        p.add_argument("--mode", choices=("http", "payload"), default="http")
        p.add_argument("--dataset")
        p.add_argument("--positive-label", choices=sorted(LABELS))
        p.add_argument("--negative-label", choices=sorted(LABELS), default="benign")
        p.add_argument("--out", type=Path, required=True)
        if name == "sample":
            p.add_argument("--rows", type=Path)
            p.add_argument(
                "--quota",
                type=int,
                default=25,
                help="maximum cases per label and disposition",
            )
            p.add_argument("--seed", default=SCHEMA)
        else:
            for key in ("packet", "left", "right"):
                p.add_argument("--" + key, type=Path, required=True)
    args = parser.parse_args(argv)
    if args.out.exists() or sidecar(args.out).exists():
        raise FileExistsError("use a fresh output path")
    args.action(args)


if __name__ == "__main__":
    main()
