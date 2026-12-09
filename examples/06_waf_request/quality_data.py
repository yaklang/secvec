"""Convert pinned passive HTTP datasets to labelled request observations."""

import argparse
import base64
import collections
import hashlib
import json
import re
import subprocess
from pathlib import Path
from tempfile import TemporaryFile
from urllib.parse import quote, urlencode

import duckdb
import numpy as np
import orjson
import pyarrow as pa
import pyarrow.parquet as pq
from prepare import normalize, raw_parts
from train import SPLITS, fast_features

LOG_REQUEST = re.compile(r'"([A-Z]+) (.*?) HTTP/[0-9.]+"')
FAMILIES = ("normal", "sqli", "xss", "ssrf", "ssti", "lfi", "traversal")


def observations(path, source):
    if source == "wafbench":
        for line in path.read_bytes().splitlines():
            obj = json.loads(line)
            q = obj.get("query") or {}
            # Preserve existing percent escapes in the publisher's query values.
            target = obj["path"]
            if q:
                target += ("&" if "?" in target else "?") + urlencode(
                    q, doseq=True, quote_via=quote, safe="%"
                )
            media = next(
                (v for k, v in obj["headers"].items() if k.lower() == "content-type"),
                "",
            )
            yield (
                "holdout",
                int(obj["label"] == "malicious"),
                obj["category"],
                (
                    obj["method"].encode(),
                    target,
                    ("Content-Type: " + media).encode(),
                    (obj.get("body") or "").encode(),
                ),
            )
        return
    table = pq.read_table(path)
    if source == "aiwaf":
        for raw, label in zip(table["text"].to_pylist(), table["label"].to_pylist()):
            # This source does not annotate families. Keep its original binary labels.
            if label in ("benign", "malicious"):
                yield "group", int(label == "malicious"), None, raw_parts(raw.encode())
    elif source == "access":
        for raw, kind in zip(table["_raw"].to_pylist(), table["Type"].to_pylist()):
            if kind not in (None, "SSRF", "XSS"):
                continue
            match = LOG_REQUEST.search(raw)
            if match is None:
                continue
            # Access logs do not contain a request body. Exclude body-bearing
            # methods for positive labels unless the query itself was observed.
            if kind and match[1] not in ("GET", "HEAD") and "?" not in match[2]:
                continue
            yield (
                "group",
                int(kind is not None),
                kind.lower() if kind else None,
                (match[1].encode(), match[2], b"", b""),
            )
    else:
        upstream = path.name.split("_")[1].split("-")[0]
        for url, idx in zip(table["request"].to_pylist(), table["label"].to_pylist()):
            fam = FAMILIES[idx]
            if fam in ("normal", "xss", "ssrf"):
                yield (
                    upstream,
                    int(fam != "normal"),
                    None if fam == "normal" else fam,
                    (b"GET", url, b"", b""),
                )


def prepare_extra(inputs, scratch, base):
    seen = set()
    routes = {s: set() for s in ("train", "calibration", "test")}
    for split in ("train", "calibration", "test", "external"):
        tab = pq.read_table(
            base / (split + ".parquet"), columns=["request_id", "route_group"]
        )
        seen.update(tab["request_id"].to_pylist())
        if split in routes:
            routes[split].update(tab["route_group"].to_pylist())
    blocked_fit = routes["calibration"] | routes["test"]
    blocked_cal = routes["train"] | routes["test"]
    raw = []
    counts = collections.Counter()
    for entry in json.loads(
        Path(__file__).with_name("quality-sources.json").read_text()
    ):
        source = entry["id"]
        for item in entry["files"]:
            path = inputs / item["local"]
            with path.open("rb") as stream:
                if (
                    path.stat().st_size != item["bytes"]
                    or hashlib.file_digest(stream, "sha256").hexdigest()
                    != item["sha256"]
                ):
                    raise ValueError(f"input mismatch: {path}")
            if path.suffix not in (".jsonl", ".parquet"):
                continue
            for original, label, family, parts in observations(path, source):
                counts[source + "/read"] += 1
                row = normalize(parts)
                if row is None:
                    continue
                row.update(
                    source=source,
                    original=original,
                    label=label,
                    family=family if label else None,
                )
                raw.append(row)
    by_id = collections.defaultdict(list)
    for row in raw:
        by_id[row["request_id"]].append(row)
    final = []
    for k, group in sorted(by_id.items()):
        if k in seen or len({r["label"] for r in group}) > 1:
            continue
        group.sort(
            key=lambda r: (
                r["source"] != "wafbench",
                r["original"] not in ("validation", "test"),
                r["source"],
            )
        )
        row = group[0]
        route = row["route_group"]
        bucket = row["bucket"]
        orig = row["original"]
        if row["source"] == "wafbench":
            split = "challenge"
        elif (
            bucket < 70
            and orig in ("train", "group")
            and not any(
                r["original"] in ("validation", "test", "holdout") for r in group
            )
        ):
            split = "train"
        elif 70 <= bucket < 85 and orig != "test":
            split = "calibration"
        elif bucket >= 85:
            split = "supplement_test"
        else:
            continue
        if split == "train" and route in blocked_fit:
            continue
        if split == "calibration" and route in blocked_cal:
            continue
        row["split"] = split
        final.append(row)
    schema = pa.schema(
        [
            ("request_id", pa.binary(32)),
            ("route_group", pa.binary(16)),
            ("split", pa.string()),
            ("source", pa.string()),
            ("original", pa.string()),
            ("label", pa.uint8()),
            ("family", pa.string()),
            ("method", pa.string()),
            ("target", pa.string()),
            ("content_type", pa.string()),
            ("body", pa.binary()),
            ("target_bytes", pa.uint32()),
            ("body_bytes", pa.uint32()),
            ("query_count", pa.uint16()),
        ]
    )
    pq.write_table(
        pa.Table.from_pylist(final, schema=schema),
        scratch / "extra-raw.parquet",
        compression="zstd",
    )
    print(
        "source rows",
        counts,
        "after request/route isolation",
        collections.Counter(
            (r["split"], r["source"], r["family"] if r["label"] else "normal")
            for r in final
        ),
    )


def encode(path, encoder, action, width):
    columns = ["method", "target", "content_type", "body"]
    with TemporaryFile() as out:
        with subprocess.Popen(
            [str(encoder), action], stdin=subprocess.PIPE, stdout=out
        ) as proc:
            try:
                for batch in pq.ParquetFile(path).iter_batches(
                    batch_size=4096, columns=columns
                ):
                    for method, target, media, body in zip(
                        *(batch.column(k).to_pylist() for k in columns)
                    ):
                        row = {
                            "method": method,
                            "target": target,
                            "content_type": media,
                            "body_b64": base64.b64encode(body).decode(),
                        }
                        proc.stdin.write(
                            orjson.dumps(row, option=orjson.OPT_APPEND_NEWLINE)
                        )
            finally:
                proc.stdin.close()
            if proc.wait():
                raise ValueError(f"{action} failed")
        out.seek(0)
        values = np.frombuffer(out.read(), dtype="<f4").reshape(-1, width)
        if (
            len(values) != pq.ParquetFile(path).metadata.num_rows
            or not np.isfinite(values).all()
        ):
            raise ValueError(f"invalid output from {action}")
        return values


def signatures(mat):
    return [
        hashlib.sha256(row).digest()[:16]
        for row in np.ascontiguousarray(mat, dtype="<f4")
    ]


def fixed(values):
    return pa.FixedSizeListArray.from_arrays(
        pa.array(np.ascontiguousarray(values, dtype="<f4").ravel()), values.shape[1]
    )


def order_digest(ids):
    return hashlib.sha256(b"".join(ids.to_pylist())).hexdigest()


def publish(base, pool, inputs, scratch, out, encoder):
    out.mkdir(parents=True, exist_ok=True)
    scratch.mkdir(parents=True, exist_ok=True)
    prepare_extra(inputs, scratch, base)
    raw = scratch / "extra-raw.parquet"
    extra = pq.read_table(raw)
    xf = encode(raw, encoder, "encode", 256)
    xc = encode(raw, encoder, "encode-content", 40)
    ff = fast_features(xf, extra)
    base_ids = set()
    base_prefix = set()
    base_fast = set()
    with duckdb.connect() as db:
        for split in SPLITS:
            tab = pq.read_table(base / (split + ".parquet"))
            x = tab["features"].combine_chunks().values.to_numpy().reshape(-1, 256)
            base_fast.update(signatures(fast_features(x, tab)))
            base_prefix.update(tab["feature_id128"].to_pylist())
            base_ids.update(tab["request_id"].to_pylist())
            indices = tab.select(["request_id"]).append_column(
                "row_idx", pa.array(np.arange(len(tab)))
            )
            db.register("indices", indices)
            db.read_parquet(str(pool)).create_view("observations", replace=True)
            observed = scratch / (split + "-observations.parquet")
            db.sql(
                "select i.row_idx,c.method,c.target,c.content_type,c.body from observations c join indices i using(request_id) order by i.row_idx"
            ).write_parquet(str(observed), compression="zstd")
            values = encode(observed, encoder, "encode-content", 40)
            if len(values) != len(tab):
                raise ValueError(f"missing or duplicate request IDs in {split}")
            sidecar = pa.table(
                {"content_features": fixed(values)}
            ).replace_schema_metadata(
                {"secvec.request_order_sha256": order_digest(tab["request_id"])}
            )
            pq.write_table(
                sidecar, out / (split + "-content.parquet"), compression="zstd"
            )
    split = extra["split"].to_pylist()
    ids = extra["request_id"].to_pylist()
    a = signatures(xf[:, :128])
    g = signatures(ff)
    v = signatures(xf)
    owners = collections.defaultdict(set)
    labels = collections.defaultdict(set)
    for i, label in enumerate(extra["label"].to_pylist()):
        labels[v[i]].add(label)
        owners[("prefix", a[i])].add(split[i])
        owners[("fast", g[i])].add(split[i])
    seen = set()
    keep = []
    for i in range(len(extra)):
        if (
            ids[i] in base_ids
            or a[i] in base_prefix
            or g[i] in base_fast
            or len(owners[("prefix", a[i])]) != 1
            or len(owners[("fast", g[i])]) != 1
            or v[i] in seen
            or len(labels[v[i]]) != 1
        ):
            continue
        seen.add(v[i])
        keep.append(i)
    ix = np.asarray(keep, dtype=int)
    cols = [
        "request_id",
        "route_group",
        "label",
        "source",
        "family",
        "method",
        "content_type",
        "target_bytes",
        "body_bytes",
        "query_count",
        "original",
        "split",
    ]
    final = (
        extra.take(ix)
        .select(cols)
        .append_column("features", fixed(xf[ix]))
        .append_column("content_features", fixed(xc[ix]))
    )
    pq.write_table(final, out / "supplement.parquet", compression="zstd")


def publish_blind(base, quality, source, scratch, encoder):
    """Reserve a second WAMM evaluation draw after excluding published requests."""
    ids = [
        pq.read_table(base / (s + ".parquet"), columns=["request_id", "route_group"])
        for s in SPLITS
    ]
    extra = pq.read_table(quality / "supplement.parquet")
    known = pa.concat_tables(
        ids + [extra.select(["request_id", "route_group"]).cast(ids[0].schema)]
    )
    with duckdb.connect() as db:
        db.register("known", known)
        db.read_parquet(str(source)).create_view("wamm")
        rows = db.sql("""select source,family,label,request_id,route_group,method,target,content_type,body,target_bytes,body_bytes,query_count,
            not exists(select 1 from known k where k.route_group=w.route_group) as new_route
            from wamm w anti join known using(request_id)
            qualify row_number() over(partition by label, family order by new_route desc, sha256(hex(request_id)||'independent-dec-2026'))<=3000
            order by label,family,request_id""").to_arrow_table()
        conflicts = {
            r[0]
            for r in db.sql("""select request_id from wamm group by request_id
            having min(label)<>max(label) or count(distinct coalesce(family,'normal'))>1""").fetchall()
        }
    path = scratch / "blind-observations.parquet"
    pq.write_table(rows, path, compression="zstd")
    x = encode(path, encoder, "encode", 256)
    c = encode(path, encoder, "encode-content", 40)
    a = signatures(x[:, :128])
    f = signatures(fast_features(x, rows))
    req = rows["request_id"].to_pylist()
    known_a = set()
    known_f = set()
    for tab in [extra] + [
        pq.read_table(
            base / (s + ".parquet"),
            columns=[
                "features",
                "method",
                "content_type",
                "query_count",
                "target_bytes",
                "body_bytes",
            ],
        )
        for s in SPLITS
    ]:
        prev = tab["features"].combine_chunks().values.to_numpy().reshape(-1, 256)
        known_a.update(signatures(prev[:, :128]))
        known_f.update(signatures(fast_features(prev, tab)))
    labels = collections.defaultdict(set)
    for key, family in zip(a, rows["family"].to_pylist()):
        labels[key].add(family)
    keep = []
    seen = set()
    for i, key in enumerate(a):
        if key in known_a or f[i] in known_f or key in seen:
            continue
        seen.add(key)
        if req[i] in conflicts or len(labels[key]) != 1:
            continue
        keep.append(i)
    ix = np.asarray(keep)
    audit = (
        rows.drop(["target", "body"])
        .take(ix)
        .append_column("features", fixed(x[ix]))
        .append_column("content_features", fixed(c[ix]))
    )
    pq.write_table(audit, quality / "blind.parquet", compression="zstd")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("base", "pool", "inputs", "scratch", "out", "encoder"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument(
        "--audit-source",
        type=Path,
        help="Optional staged WAMM parquet for the independent audit draw",
    )
    args = p.parse_args()
    audit = args.audit_source
    del args.audit_source
    args.encoder = args.encoder.resolve()
    publish(**vars(args))
    if audit is not None:
        publish_blind(args.base, args.out, audit, args.scratch, args.encoder)
