"""Curate deterministic local controls and check protected corpus splits.

check verifies exact/derived/template/source/application separation. A strict
time window requires an actual per-record observed_at timestamp. Release dates
are never substituted. curate preserves all source metadata and raw payloads.
"""

from __future__ import annotations

import argparse
import bisect
import json
from collections import Counter, defaultdict
from datetime import UTC, datetime
from fractions import Fraction
from hashlib import blake2b
from pathlib import Path
from urllib.parse import unquote_to_bytes

from corpus import (
    SPLITS,
    Source,
    Writer,
    dump,
    emit,
    file_sha,
    load,
    manifest,
    rows,
    sha,
    stable,
)
from dedup import shingles, tokens
from fingerprints import http_parts


def observed(text):
    value = datetime.fromisoformat(text)
    if value.tzinfo is None:
        raise ValueError("timestamps need an explicit offset")
    return value.astimezone(UTC)


def windows(entries):
    spans = {}
    for split, v in entries.items():
        if split not in SPLITS:
            raise ValueError("unknown split")
        start, end = observed(v["start"]), observed(v["end"])
        if start >= end or any(max(a, start) < min(b, end) for a, b in spans.values()):
            raise ValueError("invalid or overlapping time ranges")
        spans[split] = start, end
    ordered = [spans[k] for k in ("train", "calibration", "validation", "development", "blind") if k in spans]
    if ordered != sorted(ordered):
        raise ValueError("time windows are out of split order")
    return spans


def _unique_keys(items):
    obj = dict(items)
    if len(items) != len(obj):
        raise ValueError("keep duplicate JSON names in their original order")
    return obj


def canonical(row, raw):
    """For HTTP similarity only, ignore generated headers and canonicalize JSON."""
    if row["input_type"] == "payload":
        return raw
    verb, path, query, _, body, _, media, _ = http_parts(raw)
    if b"json" in media and body:
        try:
            body = dump(json.loads(body, object_pairs_hook=_unique_keys))
        except (ValueError, RecursionError, UnicodeError):
            pass
    if media == b"application/x-www-form-urlencoded":
        body = b"&".join(sorted(body.split(b"&")))
    fields = b"&".join(sorted(query.split(b"&")))
    try:
        content = b"\n".join((verb, unquote_to_bytes(path), unquote_to_bytes(fields), media, body))
        content.decode("utf8")
    except UnicodeError:
        # Binary files remain raw elsewhere. Never turn unknown code points
        # into the same replacement token when grouping.
        return ("binary:" + sha(raw)).encode()
    return content


def grams(data):
    """Compact keys nominate candidate pairs. Full shingle sets verify near matches."""
    return {
        int.from_bytes(blake2b(dump(item), digest_size=8).digest(), "big") for item in shingles(tokens(data))
    }


def prefix_pairs(sets, threshold):
    """AllPairs prefix filter under one deterministic global token ordering.

    If Jaccard >= t then overlap >= ceil(t * max(n,m)). The prefix lengths
    n-ceil(t*n)+1 and m-ceil(t*m)+1 must intersect. No posting list is capped.
    """
    q = Fraction(str(threshold))
    if not 0 < q <= 1:
        raise ValueError("invalid threshold")
    order = Counter()
    for grams_set in sets:
        order.update(grams_set)
    table = defaultdict(list)
    for i in sorted(range(len(sets)), key=lambda i: (len(sets[i]), i)):
        g = sets[i]
        need = (len(g) * q.numerator + q.denominator - 1) // q.denominator
        prefix = sorted(g, key=lambda x: (order[x], x))[: len(g) - need + 1]
        options = set()
        for f in prefix:
            rows = table[f]
            start = bisect.bisect_left(rows, (need, -1))
            options.update(j for _, j in rows[start:])
        for j in sorted(options):
            b = sets[j]
            common = len(g & b)
            if common * q.denominator >= (len(g) + len(b) - common) * q.numerator:
                yield j, i
        for f in prefix:
            table[f].append((len(g), i))


def near_pairs(items, threshold):
    sets = [grams(item) for item in items]
    q = Fraction(str(threshold))
    for a, b in prefix_pairs(sets, q):
        left = shingles(tokens(items[a]))
        right = shingles(tokens(items[b]))
        n = len(left & right)
        if n * q.denominator >= (len(left) + len(right) - n) * q.numerator:
            yield a, b


def identities(row):
    for k in ("sha256", "source_group", "application_group", "template_group", "derivation_group"):
        if not row.get(k):
            raise ValueError(f"missing {k}")
        yield k, row[k]
    yield "source_id", row["source_id"]
    pair = row.get("metadata", {}).get("pair_group")
    if pair:
        yield "payload_origin", pair
    if row["input_type"] == "payload":
        yield "payload_origin", row["sha256"]
    for f in row["field_annotations"]:
        if f.get("evidence"):
            yield "payload_origin", f["normalized_sha256"]


def check(paths, threshold=0.9, periods=None):
    if not 0 <= threshold <= 1:
        raise ValueError("invalid near threshold")
    spans = windows(periods) if periods is not None else None
    groups = {}
    violations = Counter()
    missing = Counter()
    counts = Counter()
    materials = []
    partitions = []
    documents = []
    timestamps = Counter()
    for path in paths:
        info = manifest(path)
        split = info["split"]
        documents.append({"sha256": file_sha(f"{path}.manifest.json"), "split": split, "rows": info["rows"]})
        for r, b in rows(path):
            counts[split] += 1
            stamp = r.get("metadata", {}).get("observed_at")
            if stamp is not None:
                timestamps[split] += 1
                when = observed(stamp)
                if spans is not None and (
                    split not in spans or not spans[split][0] <= when < spans[split][1]
                ):
                    violations["outside_time_window"] += 1
            else:
                missing[split] += 1
                if spans is not None:
                    violations["missing_observation_time"] += 1
            for key in identities(r):
                if groups.setdefault(key, split) != split:
                    violations[key[0]] += 1
            if threshold:
                materials.append(canonical(r, b))
                partitions.append(split)
    if threshold and len(counts) > 1:
        for i, j in near_pairs(materials, threshold):
            if partitions[i] != partitions[j]:
                violations["near"] += 1
    return {
        "schema": "secvec.isolation.v1",
        "ok": not bool(violations),
        "counts": counts,
        "documents": documents,
        "violations": violations,
        "near_threshold": threshold,
        "verified_timestamps": timestamps,
        "missing_timestamps": missing,
        "time_windows": periods,
        "time_checked": spans is not None,
    }


def curated_ids(path, threshold, maximum, exclude):
    parents = []
    samples = []
    by_material = {}
    templates = Counter()
    reasons = Counter()
    for i, (r, b) in enumerate(rows(path)):
        if i in exclude:
            reasons["quarantine"] += 1
            continue
        normalized = canonical(r, b)
        key = sha(normalized)
        if key in by_material:
            if by_material[key] != r["reviewed_label"]:
                raise ValueError("conflicting canonical labels require review")
            reasons["canonical_duplicate"] += 1
            continue
        by_material[key] = r["reviewed_label"]
        samples.append(normalized)
        parents.append((i, r["template_group"], r["reviewed_label"]))
    root = list(range(len(samples)))

    def find(i):
        while i != root[i]:
            root[i] = root[root[i]]
            i = root[i]
        return i

    pairs = 0
    if threshold:
        for i, j in near_pairs(samples, threshold):
            left, right = find(i), find(j)
            if left != right:
                if parents[left][2] != parents[right][2]:
                    raise ValueError("conflicting labels in a near cluster require review")
                root[max(left, right)] = min(left, right)
            pairs += 1
    keep = set()
    for i, (idx, t, _) in enumerate(parents):
        if i != find(i):
            reasons["near_cluster"] += 1
        elif maximum and templates[t] >= maximum:
            reasons["template_cap"] += 1
        else:
            keep.add(idx)
            templates[t] += 1
    return keep, {"excluded": reasons, "near_pairs": pairs, "templates": len(templates)}


def curate(path, dest, version, threshold=0.9, maximum=0, quarantine=None):
    source = manifest(path)
    exclude = set()
    if quarantine is not None:
        q = load(quarantine)
        if q["source_sha256"] != source["files"]["bin"]["sha256"]:
            raise ValueError("quarantine source mismatch")
        exclude = set(q["ordinals"])
        if any(type(i) is not int or not 0 <= i < source["rows"] for i in exclude):
            raise ValueError("invalid quarantine row")
    if maximum < 0 or not 0 <= threshold <= 1:
        raise ValueError("invalid template cap or threshold")
    keep, stats = curated_ids(path, threshold, maximum, exclude)
    if len(keep) + sum(stats["excluded"].values()) != source["rows"]:
        raise ValueError("incomplete source accounting")
    sources = [Source(**s) for s in source["sources"].values()]
    with (
        Writer(dest, source["input_type"], sources, version=version, split=source["split"]) as out,
        open(f"{path}.normalized", "rb") as norm,
    ):
        for i, (r, b) in enumerate(rows(path)):
            if i not in keep:
                continue
            pairs = []
            for f in r["field_annotations"]:
                norm.seek(f["normalized_offset"])
                pairs.append((f, norm.read(f["normalized_length"])))
            accepted = out.add(
                b,
                source=r["source_id"],
                original=r["original_label"],
                label=r["reviewed_label"],
                confidence=r["label_confidence"],
                application=r["application_group"],
                template=r["template_group"],
                parent=r["derivation_group"],
                basis=r["review_basis"],
                fields=pairs,
                coverage=r["expected_coverage"],
                decoded=r["decoded_metadata"],
                metadata=dict(r.get("metadata", {}), parent_ordinal=i),
            )
            if not accepted:
                raise ValueError("duplicate marked retained")
    report = dict(
        schema="secvec.curation.v1",
        source_manifest_sha256=file_sha(f"{path}.manifest.json"),
        result_manifest_sha256=file_sha(f"{dest}.manifest.json"),
        quarantine_sha256=file_sha(quarantine) if quarantine else None,
        tool_sha256=stable(
            {
                name: file_sha(Path(__file__).with_name(name))
                for name in ("isolation.py", "dedup.py", "fingerprints.py", "corpus.py")
            }
        ),
        source_rows=source["rows"],
        retained=len(keep),
        threshold=threshold,
        max_per_template=maximum,
        **stats,
    )
    emit(f"{dest}.curation.json", report)
    return report


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    a = sub.add_parser("check")
    a.add_argument("corpus", nargs="+", type=Path)
    a.add_argument("--windows", type=Path)
    a.add_argument("--threshold", type=float, default=0.9)
    a.add_argument("--out", type=Path, required=True)
    a = sub.add_parser("curate")
    a.add_argument("source", type=Path)
    a.add_argument("out", type=Path)
    a.add_argument("--threshold", type=float, default=0.9)
    a.add_argument("--version", required=True)
    a.add_argument("--max-per-template", type=int, default=0)
    a.add_argument("--quarantine", type=Path)
    o = p.parse_args()
    if o.command == "check":
        report = check(o.corpus, o.threshold, load(o.windows) if o.windows else None)
        with o.out.open("xb") as f:
            f.write(dump(report) + b"\n")
        raise SystemExit(0 if report["ok"] else 1)
    print(dump(curate(o.source, o.out, o.version, o.threshold, o.max_per_template, o.quarantine)).decode())
