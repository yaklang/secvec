"""Build the historical training views used with the WAF recall supplement."""

import argparse
import base64
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

import duckdb
import numpy as np
import orjson
import pyarrow as pa
import pyarrow.parquet as pq
from quality_data import encode, fixed, order_digest, signatures
from quality_train import decisions, native_scores, vectors
from scipy import sparse
from train import fast_features

META = ("request_id", "route_group", "label", "source", "family")
WIRE = ("method", "target", "content_type", "body")


def term_counts(raw_path, encoder):
    """The Go encoder emits a uint16 length followed by that many little-endian IDs."""
    with tempfile.TemporaryFile() as stream:
        with subprocess.Popen(
            [str(encoder), "encode-text-terms"], stdin=subprocess.PIPE, stdout=stream
        ) as proc:
            source = pq.ParquetFile(raw_path)
            for batch in source.iter_batches(batch_size=1024, columns=list(WIRE)):
                for method, target, media, body in zip(
                    *(col.to_pylist() for col in batch.columns)
                ):
                    proc.stdin.write(
                        orjson.dumps(
                            {
                                "method": method,
                                "target": target,
                                "content_type": media,
                                "body_b64": base64.b64encode(body).decode("ascii"),
                            },
                            option=orjson.OPT_APPEND_NEWLINE,
                        )
                    )
            proc.stdin.close()
            if proc.wait():
                raise RuntimeError("Go text encoder failed")
        stream.seek(0)
        data = np.fromfile(stream, dtype="<u2")
    n = source.metadata.num_rows
    ptr = np.zeros(n + 1, dtype=np.int64)
    cols = np.empty(len(data) - n, dtype=np.int32)
    start = 0
    for row in range(n):
        size = int(data[start])
        ptr[row + 1] = ptr[row] + size
        cols[ptr[row] : ptr[row + 1]] = data[start + 1 : start + 1 + size]
        start += 1 + size
    if start != len(data) or len(cols) and cols.max() >= 32768:
        raise ValueError("invalid numerical term stream")
    mat = sparse.csr_matrix(
        (np.ones(len(cols), dtype=np.uint16), cols, ptr), shape=(n, 32768)
    )
    mat.sum_duplicates()
    mat.sort_indices()
    return mat


def historical_inputs(base, quality, split, seen):
    rows = pq.read_table(base / f"{split}.parquet")
    side = pq.read_table(quality / f"{split}-content.parquet")
    if (
        order_digest(rows["request_id"])
        != side.schema.metadata[b"secvec.request_order_sha256"].decode()
    ):
        raise ValueError("content sidecar belongs to a different base dataset")
    x = vectors(rows, "features", 256)
    f = fast_features(x, rows)
    ids = signatures(f)
    keep = np.array([k not in seen for k in ids])
    seen.update(ids)
    add = pq.read_table(quality / "supplement.parquet", filters=[("split", "=", split)])
    addx = vectors(add, "features", 256)
    return (
        pa.concat_tables(
            [rows.filter(keep).select(META), add.select(META)],
            promote_options="permissive",
        ),
        np.concatenate((x[keep], addx)),
        np.concatenate((f[keep], fast_features(addx, add))),
        np.concatenate(
            (
                vectors(side, "content_features", 40)[keep],
                vectors(add, "content_features", 40),
            )
        ),
    )


def align_wire(meta, sources, out):
    wanted = meta.select(["request_id"]).append_column(
        "ordinal", pa.array(np.arange(len(meta)))
    )
    with duckdb.connect() as db:
        db.register("wanted", wanted)
        db.read_parquet([str(p) for p in sources], union_by_name=True).create_view(
            "wire"
        )
        query = db.sql("""select method,target,content_type,body from
            (select request_id,first(method) method,first(target) target,
            first(content_type) content_type,first(body) body from wire
            semi join wanted using(request_id) group by request_id)
            join wanted using(request_id) order by ordinal""")
        query.write_parquet(str(out), compression="zstd")
    if pq.ParquetFile(out).metadata.num_rows != len(meta):
        raise ValueError("missing request IDs in the local source pool")


def check_digest(path, expected):
    with path.open("rb") as fd:
        if hashlib.file_digest(fd, "sha256").hexdigest() != expected:
            raise ValueError(f"unexpected SHA-256 for {path.name}")


def build(args):
    manifest = json.loads((args.delta / "manifest.json").read_text())
    check_digest(args.profile, manifest["base_profile_sha256"])
    profile = json.loads(args.profile.read_text())
    args.out.mkdir(exist_ok=True, parents=True)
    seen = set()
    with tempfile.TemporaryDirectory(dir=args.out) as scratch:
        raw = Path(scratch) / "observations.parquet"
        for split in ("train", "calibration"):
            meta, x, f, c = historical_inputs(args.base, args.quality, split, seen)
            if (
                order_digest(meta["request_id"])
                != manifest["historical_order_sha256"][split]
            ):
                raise ValueError(
                    f"{split} request order differs from the recall supplement"
                )
            align_wire(meta, [args.pool, args.quality_stage / "extra-raw.parquet"], raw)
            shapes = encode(raw, args.encoder, "encode-field-stats", 80)
            terms = term_counts(raw, args.encoder)
            native = native_scores(args.encoder, args.base, x, meta["label"].to_numpy())
            old, _ = decisions(profile, x, f, c, native)
            meta = meta.append_column("split", pa.array([split] * len(meta)))
            for name, ar in [
                ("shape", shapes),
                ("content", c),
                ("fast_tail", f[:, 76:80]),
            ]:
                meta = meta.append_column(name, fixed(np.ascontiguousarray(ar)))
            meta = meta.append_column("native", pa.array(native)).append_column(
                "previous", pa.array(old)
            )
            pq.write_table(meta, args.out / f"{split}.parquet", compression="zstd")
            sparse.save_npz(args.out / f"{split}-terms.npz", terms)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for flag in ("base", "quality", "delta", "pool", "quality-stage", "encoder", "out"):
        p.add_argument("--" + flag, type=Path, required=True)
    p.add_argument(
        "--profile",
        type=Path,
        default=Path(__file__).with_name("waf-cascade-low-fp.json"),
    )
    build(p.parse_args())
