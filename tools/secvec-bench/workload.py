"""Build a private, deterministic B11 HTTP mix from authorized local development inputs.

  python3 workload.py --recipe recipe.json --input app=app.bin --out private/run-v1
  GOMAXPROCS=1 secvec-http-bench -format framed -runs 3 -rows times.jsonl \
    < private/run-v1/requests.bin > timings.jsonl

A recipe has schema="secvec.workload.recipe.v1", id, seed, order ("hash" or
"source") and inputs. Each input has id, sha256, origin, version, transport
("wire" or "trusted_decoded"), and take ("all" or a positive integer).
Choose take before looking at any results. The input label bit is preserved
only as a projection. Use the original corpora for accuracy benchmarks.
With --emit metadata, no request bytes are stored. Use --emit stdout for
a pipe into a local benchmark and keep its SHA-256 in the workload manifest.
When piping, enable shell pipefail and verify the consumer's input SHA-256.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sqlite3
import struct
import sys
import tempfile
from collections import Counter, defaultdict
from contextlib import ExitStack, closing
from pathlib import Path

from bench_metrics import bucket
from corpus import FRAME, dump, emit, file_sha, frames, manifest, stable
from fingerprints import features

SCHEMA = "secvec.workload.recipe.v1"
ORIGINS = {"published_benchmark", "official_example", "protocol_fixture", "synthetic", "authorized_redacted"}
AXES = ("bytes", "entity_bytes", "header_count", "query_form_pairs", "pct_depth_hint", "kind")
NAME = re.compile(r"[A-Za-z0-9_.-]{1,96}")


def unique(items):
    if len(items) != len(dict(items)):
        raise ValueError("duplicate recipe key")
    return dict(items)


def label(value):
    return isinstance(value, str) and NAME.fullmatch(value)


def validate(recipe, paths):
    if not isinstance(recipe, dict) or set(recipe) != {"schema", "id", "seed", "order", "inputs"}:
        raise ValueError("invalid recipe keys")
    if recipe["schema"] != SCHEMA or recipe["order"] not in ("source", "hash"):
        raise ValueError("unsupported recipe or order")
    if not label(recipe["id"]) or not label(recipe["seed"]):
        raise ValueError("invalid id or seed")
    inputs = recipe["inputs"]
    if not isinstance(inputs, list) or not inputs:
        raise ValueError("missing input sources")
    ids, hashes, transports = set(), set(), set()
    for src in inputs:
        if not isinstance(src, dict) or set(src) != {
            "id",
            "sha256",
            "origin",
            "version",
            "transport",
            "take",
        }:
            raise ValueError("invalid source keys")
        if (
            not label(src["id"])
            or not label(src["version"])
            or not label(src["origin"])
            or src["origin"] not in ORIGINS
        ):
            raise ValueError("invalid origin, version or input name")
        if src["transport"] not in ("wire", "trusted_decoded"):
            raise ValueError("invalid transport")
        if src["take"] != "all" and not (type(src["take"]) is int and 0 < src["take"] <= 2**32):
            raise ValueError("invalid source quota")
        digest = src["sha256"]
        if not isinstance(digest, str) or not re.fullmatch("[a-f0-9]{64}", digest):
            raise ValueError("invalid source SHA-256")
        if src["id"] in ids or digest in hashes:
            raise ValueError("repeated source id or identical input")
        ids.add(src["id"])
        hashes.add(digest)
        transports.add(src["transport"])
    if ids != set(paths) or len(transports) != 1:
        raise ValueError("unexpected inputs or mixed trusted and wire transports")


def check_sidecar(path, src):
    # Legacy framed files have no native sidecar. If present, verify split and transport.
    side = path.with_suffix(".manifest.json")
    if not side.exists():
        return None
    m = manifest(path.with_suffix(""))
    if m["split"] != "development" or m["input_type"] != "http":
        raise ValueError("only HTTP development corpora are eligible")
    if m["files"]["bin"]["sha256"] != src["sha256"]:
        raise ValueError("sidecar does not describe the pinned input")
    trusted = m["expected_coverage"].get("trusted_decoded", 0)
    if trusted != (m["rows"] if src["transport"] == "trusted_decoded" else 0):
        raise ValueError("transport mismatch")
    return file_sha(side)


def schedule(db, n, spec, path, recipe):
    """Sample without replacement. Input ordinal, never label or score, determines priority."""
    base = dump([recipe["seed"], spec["id"], spec["sha256"]])
    priority = hashlib.sha256(b"take" + base)
    ordering = hashlib.sha256(b"order" + base)
    source = hashlib.sha256()
    requested = spec["take"]
    sidecar = check_sidecar(path, spec)
    total = 0
    # Only private offsets and digests enter SQLite. Request bytes stay in the source.
    for ordinal, (idx, y, offset, raw) in enumerate(frames(path)):
        source.update(FRAME.pack(idx, y, len(raw)))
        source.update(raw)
        key = struct.pack(">IQ", n, ordinal)
        order = ordering.copy()
        rank = priority.copy()
        rank.update(key)
        order.update(key)
        row = (
            order.digest() if recipe["order"] == "hash" else key,
            n,
            ordinal,
            idx,
            offset,
            y,
            len(raw),
            hashlib.sha256(raw).digest(),
        )
        if requested == "all":
            db.execute("INSERT INTO schedule VALUES(?,?,?,?,?,?,?,?)", row)
        else:
            db.execute("INSERT INTO pool VALUES(?,?,?,?,?,?,?,?,?)", (rank.digest(), *row))
        total += 1
    if total == 0 or source.hexdigest() != spec["sha256"]:
        raise ValueError(f"empty or changed input {n}")
    selected = total if requested == "all" else requested
    if selected > total:
        raise ValueError(f"input {n} has fewer rows than requested")
    if requested != "all":
        db.execute(
            "INSERT INTO schedule SELECT pos,src,ord,idx,off,y,size,sha FROM pool ORDER BY rank,ord LIMIT ?",
            (selected,),
        )
        db.execute("DELETE FROM pool")
    return {"available": total, "selected": selected, "corpus_manifest_sha256": sidecar}


def render(db, inputs, mix, mapping):
    hist = defaultdict(Counter)
    per_source = defaultdict(Counter)
    maximum = 0
    emitted = hashlib.sha256()
    for new_id, (_, src, ordinal, old_id, offset, y, size, digest) in enumerate(
        db.execute("SELECT * FROM schedule ORDER BY pos,src,ord")
    ):
        name, handle = inputs[src]
        handle.seek(offset - FRAME.size)
        if handle.read(FRAME.size) != FRAME.pack(old_id, y, size):
            raise ValueError("source frame changed after indexing")
        raw = handle.read(size)
        if len(raw) != size or hashlib.sha256(raw).digest() != digest:
            raise ValueError("source bytes changed after indexing")
        header = FRAME.pack(new_id, y, size)
        emitted.update(header)
        emitted.update(raw)
        if mix is not None:
            mix.write(header)
            mix.write(raw)
        stats = features(raw)
        tags = {k: stats[k] for k in AXES}
        for key, value in tags.items():
            label = str(value) if key in ("pct_depth_hint", "kind") else bucket(value)
            hist[key][label] += 1
        per_source[name].update(rows=1, request_bytes=size, projected_ones=y)
        maximum = max(maximum, size)
        mapping.write(
            dump(
                dict(
                    id=new_id,
                    source=name,
                    ordinal=ordinal,
                    original_id=old_id,
                    raw_offset=offset,
                    y=y,
                    sha256=digest.hex(),
                    **tags,
                )
            )
            + b"\n"
        )
    return {
        "input_sha256": emitted.hexdigest(),
        "max_request_bytes": maximum,
        "distribution": hist,
        "sources": per_source,
    }


def build(recipe, paths, out, delivery="file", stream=None):
    validate(recipe, paths)
    if delivery not in ("file", "stdout", "metadata") or (
        delivery == "stdout" and (stream is None or stream.isatty())
    ):
        raise ValueError("use a noninteractive binary pipe for stdout delivery")
    if out.exists():
        raise FileExistsError(out)
    out.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        stage = Path(tmp)
        mix = stage / "requests.bin"
        mapping = stage / "mapping.jsonl"
        with closing(sqlite3.connect(stage / "index")) as db, ExitStack() as stack:
            columns = (
                "pos BLOB,src INTEGER,ord INTEGER,idx INTEGER,off INTEGER,y INTEGER,size INTEGER,sha BLOB"
            )
            db.execute(f"CREATE TABLE schedule({columns}, PRIMARY KEY(pos,src,ord)) WITHOUT ROWID")
            db.execute(f"CREATE TABLE pool(rank BLOB,{columns}, PRIMARY KEY(rank,ord)) WITHOUT ROWID")
            meta = {}
            inputs = []
            for n, src in enumerate(recipe["inputs"]):
                name = src["id"]
                path = paths[name]
                if not path.is_file():
                    raise ValueError("framed inputs must be local files")
                meta[name] = schedule(db, n, src, path, recipe)
                inputs.append((name, stack.enter_context(path.open("rb"))))
            count = sum(v["selected"] for v in meta.values())
            if count > 2**32:
                raise ValueError("mix exceeds framed id range")
            output = (
                stack.enter_context(mix.open("xb"))
                if delivery == "file"
                else stream
                if delivery == "stdout"
                else None
            )
            with mapping.open("xb") as rows:
                result = render(db, inputs, output, rows)
            if output is not None:
                output.flush()
        (stage / "index").unlink()
        if delivery == "file" and file_sha(mix) != result["input_sha256"]:
            raise ValueError("output digest mismatch")
        for name, stats in result["sources"].items():
            if stats["rows"] != meta[name]["selected"]:
                raise ValueError("incomplete schedule")
            result["sources"][name] = {**stats, **meta[name]}
        result.update(
            schema="secvec.workload.v1",
            recipe=recipe,
            recipe_sha256=stable(recipe),
            rows=count,
            request_bytes=sum(v["request_bytes"] for v in result["sources"].values()),
            delivery=delivery,
            mapping_sha256=file_sha(mapping),
            notes=[
                "Byte lengths exclude framing. Percent depth and query/form pair counts are lexical indicators, not parser results.",
                "Per-source quotas are workload scenarios. Use complete source-specific benchmarks for accuracy.",
            ],
        )
        emit(stage / "workload.json", result)
        if out.exists():
            raise FileExistsError(out)
        stage.rename(out)
    return result


def main():
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument("--recipe", type=Path, required=True)
    cli.add_argument("--input", action="append", metavar="ID=FILE", required=True)
    cli.add_argument(
        "--out",
        type=Path,
        required=True,
        help="new directory for requests.bin, mapping.jsonl and workload.json",
    )
    cli.add_argument(
        "--emit",
        choices=("file", "stdout", "metadata"),
        default="file",
        help="write requests.bin, pipe binary frames, or only index data",
    )
    args = cli.parse_args()
    paths = {}
    for pair in args.input:
        key, sep, value = pair.partition("=")
        if not sep or not value or key in paths:
            cli.error("inputs must be unique ID=FILE pairs")
        paths[key] = Path(value)
    os.umask(0o077)
    recipe = json.loads(args.recipe.read_bytes(), object_pairs_hook=unique)
    build(recipe, paths, args.out, args.emit, sys.stdout.buffer)


if __name__ == "__main__":
    main()
