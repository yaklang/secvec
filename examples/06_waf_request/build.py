"""Build a numerical, route-disjoint WAF corpus from prepare.py scratch files."""

import argparse
import base64
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

import duckdb
import numpy as np
import pyarrow as pa
import pyarrow.parquet as pq


def sql_path(path):
    return "'" + str(path).replace("'", "''") + "'"


def index(db, scratch):
    paths = [
        scratch / (s + ".parquet") for s in ("waf_v2", "micro", "wamm", "openappsec")
    ]
    db.read_parquet([str(p) for p in paths]).create_view("incoming", replace=True)
    # Quarantine canonical inputs with conflicting binary labels. Keep every
    # upstream evaluation identity out of fitting, including cross-source copies.
    db.execute("""create or replace table keys as
        select request_id, min(label)<>max(label) as conflict,
        bool_or(upstream_split<>'train') as reserved,
        bool_or(upstream_split in ('test','heldout','external')) as seen_test,
        bool_or(upstream_split in ('heldout','external')) as external
        from incoming group by request_id""")
    db.execute("""create or replace table candidates as
        with eligible as (select r.*,
          case
            when upstream_split in ('heldout','external') then 'external'
            when bucket<70 and upstream_split='train' and not k.reserved then 'train'
            when bucket>=70 and bucket<85 and not k.seen_test then 'calibration'
            when bucket>=85 and not k.external then 'test'
          end as split
          from incoming r join keys k using(request_id) where not k.conflict),
        uniq as (select * from eligible where split is not null
          qualify row_number() over(partition by request_id order by
            case when source='wamm' then 0 when upstream_split<>'train' then 1 else 2 end,
            source,upstream_split,coalesce(family,''),origin,header_count)=1)
        select * from uniq""")
    print(
        "Canonical IDs / conflicts:",
        db.execute("select count(*),count_if(conflict) from keys").fetchone(),
        flush=True,
    )
    print(
        "Before group balancing:",
        db.execute("""select split,source,label,count(*),count(distinct route_group)
                                               from candidates group by all order by 1,2,3""").fetchall(),
        flush=True,
    )


TARGETS = {"train": 400000, "calibration": 50000, "test": 50000}
D = 256


def pool(db, scratch):
    # Cap the dominant templates before vectorization. A single root route
    # accounts for over a million of the upstream URL strings.
    dst = scratch / "pool.parquet"
    db.execute(f"""copy (
      with grouped as (select *,
        row_number() over(partition by split,source,label,route_group order by request_id) as grp_n
        from candidates), bounded as (
        select * from grouped where grp_n<=case when split='train' then 12000
          when split='external' then 2500 else 4000 end),
      ranked as (select *,row_number() over(partition by split,source,label order by grp_n,request_id) as source_n
        from bounded)
      select * exclude(grp_n,source_n) from ranked
      where source_n<=case when split='external' then 18000 when split='train' then 420000 else 90000 end
      order by split,source,label,request_id)
      to {sql_path(dst)} (format parquet, compression zstd,row_group_size 8192)""")
    print(
        "Pool:",
        db.execute(
            "select split,source,label,count(*) from read_parquet(?) group by all order by 1,2,3",
            [str(dst)],
        ).fetchall(),
        flush=True,
    )


def encode(scratch, encoder):
    pf = pq.ParquetFile(scratch / "pool.parquet")
    spec = pf.schema_arrow
    meta = [k for k in spec.names if k not in ("target", "body", "bucket")]
    out_schema = pa.schema(
        [spec.field(k) for k in meta]
        + [
            ("feature_id64", pa.binary(16)),
            ("feature_id128", pa.binary(16)),
            ("feature_id256", pa.binary(16)),
            ("features", pa.list_(pa.float32(), D)),
        ]
    )
    partial = scratch / "encoded.partial"
    n = 0
    with pq.ParquetWriter(
        partial,
        out_schema,
        compression="zstd",
        compression_level=3,
        use_dictionary=[
            x
            for x in (
                "source",
                "origin",
                "family",
                "method",
                "content_type",
                "split",
                "upstream_split",
            )
        ],
    ) as out:
        for batch in pf.iter_batches(batch_size=8192):
            m, t, c, b = (
                batch.column(k).to_pylist()
                for k in ("method", "target", "content_type", "body")
            )
            lines = bytearray()
            for method, target, ct, body in zip(m, t, c, b):
                item = {
                    "method": method,
                    "target": target,
                    "content_type": ct,
                    "body_b64": base64.b64encode(body).decode(),
                }
                lines.extend(
                    json.dumps(item, ensure_ascii=False, separators=(",", ":")).encode()
                )
                lines.append(10)
            data = subprocess.run(
                [str(encoder), "encode"],
                input=lines,
                stdout=subprocess.PIPE,
                check=True,
            ).stdout
            v = np.frombuffer(data, dtype="<f4").reshape(len(batch), D)
            if not np.isfinite(v).all() or np.any(v[:, 128:192]):
                raise ValueError(
                    "invalid feature block or unexpected transport observation"
                )
            ids = []
            for dim in (64, 128, 256):
                ids.append(
                    pa.array(
                        [hashlib.sha256(row[:dim]).digest()[:16] for row in v],
                        type=pa.binary(16),
                    )
                )
            features = pa.FixedSizeListArray.from_arrays(pa.array(v.reshape(-1)), D)
            out.write_batch(
                pa.RecordBatch.from_arrays(
                    [batch.column(k) for k in meta] + ids + [features],
                    schema=out_schema,
                )
            )
            n += len(batch)
            if n // 100000 != (n - len(batch)) // 100000:
                print("Encoded", n, flush=True)
    partial.replace(scratch / "encoded.parquet")
    print("Encoded", n, "rows", flush=True)


def publish(db, scratch, dest, encoder):
    dest.mkdir(parents=True, exist_ok=False)
    db.read_parquet(str(scratch / "encoded.parquet")).create_view(
        "encoded", replace=True
    )
    # Splits for the three main partitions are completely route-disjoint.
    # External probes may visit the same route; flag that explicitly on export.
    db.execute("""create or replace table collisions as
        select feature_id128,count(distinct split)>1 as crossing from encoded group by feature_id128""")
    db.execute("""create or replace table conflicts256 as
        select feature_id256 from encoded group by feature_id256 having min(label)<>max(label)""")
    db.execute("""create or replace table unique_vectors as
        select e.* exclude(features) from encoded e
        join collisions using(feature_id128) anti join conflicts256 using(feature_id256)
        where not crossing
        qualify row_number() over(partition by feature_id256 order by request_id)=1""")
    # A 64d score must not effectively see one of its test points during fitting.
    # Assign overlapping prefixes without consulting labels; keep the partition
    # containing the largest number of eligible wide observations for the prefix.
    db.execute("""create or replace table prefix_owner as
        select feature_id64,split,count(*) as population from unique_vectors
        group by feature_id64,split
        qualify row_number() over(partition by feature_id64 order by count(*) desc,split)=1""")
    db.execute("""create or replace table eligible as select u.* from unique_vectors u
        join prefix_owner using(feature_id64,split)""")
    balance = db.execute(
        "select split,label,count(*) from eligible group by all"
    ).fetchall()
    print("Eligible:", balance, flush=True)
    counts = {(s, k): n for s, k, n in balance}
    quotas = []
    for split, n in TARGETS.items():
        available = [counts.get((split, k), 0) for k in (0, 1)]
        if sum(available) < n:
            raise ValueError(f"{split}: needs {n}, available {available}")
        positives = min(available[1], max(round(n * 0.30), n - available[0]))
        quotas.extend([(split, 0, n - positives), (split, 1, positives)])
    db.execute("create or replace table quotas(split varchar,label utinyint,n bigint)")
    db.executemany("insert into quotas values(?,?,?)", quotas)
    db.execute("""create or replace table chosen as
        with ranked as (select *,row_number() over(
            partition by split,label,source,route_group order by request_id) as nr
            from eligible where split<>'external')
        select r.request_id,r.split,r.route_group from ranked r join quotas q using(split,label)
        qualify row_number() over(partition by r.split,r.label order by nr,r.request_id)<=q.n""")
    # An additional source benchmark is kept outside the 500k target.
    db.execute("""insert into chosen
        with r as (select *,row_number() over(partition by source,label,route_group order by request_id) as nr
        from eligible where split='external')
        select request_id,split,route_group from r
        qualify row_number() over(partition by source,label order by nr,request_id)<=8000""")
    known_routes = {
        x[0]
        for x in db.execute(
            "select distinct route_group from chosen where split='train'"
        ).fetchall()
    }
    chosen = {r[0] for r in db.execute("select request_id from chosen").fetchall()}
    files = {}
    pf = pq.ParquetFile(scratch / "encoded.parquet")
    schema = pf.schema_arrow.append(
        pa.field("route_seen_in_train", pa.bool_())
    ).with_metadata(
        {
            b"secvec.feature_view": b"waf_request_v1",
            b"secvec.dimensions": b"64,128,256",
            b"secvec.transport_observed": b"false",
        }
    )
    try:
        for batch in pf.iter_batches(batch_size=8192):
            ix = [
                i
                for i, k in enumerate(batch.column("request_id").to_pylist())
                if k in chosen
            ]
            if not ix:
                continue
            subset = batch.take(pa.array(ix))
            for split in set(subset.column("split").to_pylist()):
                table = pa.Table.from_batches([subset]).filter(
                    pa.compute.equal(subset.column("split"), split)
                )
                table = table.append_column(
                    "route_seen_in_train",
                    pa.array(
                        [r in known_routes for r in table["route_group"].to_pylist()]
                    ),
                )
                if split not in files:
                    files[split] = pq.ParquetWriter(
                        dest / (split + ".parquet"),
                        schema,
                        compression="zstd",
                        compression_level=5,
                        use_dictionary=[
                            "source",
                            "origin",
                            "family",
                            "method",
                            "content_type",
                            "upstream_split",
                            "split",
                        ],
                    )
                files[split].write_table(table.cast(schema))
    finally:
        for f in files.values():
            f.close()
    (dest / "dimensions.json").write_bytes(
        subprocess.check_output([str(encoder), "dimensions"])
    )
    stats = {
        "stage": {
            p.stem: json.loads(p.read_text()) for p in scratch.glob("*.counts.json")
        },
        "canonical_ids_before_quality_filters": db.execute(
            "select count(*) from keys"
        ).fetchone()[0],
        "rows_dropped_for_64d_partition_ownership": db.execute(
            "select (select count(*) from unique_vectors)-(select count(*) from eligible)"
        ).fetchone()[0],
        "canonical_conflicting_ids": db.execute(
            "select count(*) from keys where conflict"
        ).fetchone()[0],
        "cross_split_128_signatures_removed": db.execute(
            "select count(*) from collisions where crossing"
        ).fetchone()[0],
        "conflicting_256_signatures_removed": db.execute(
            "select count(*) from conflicts256"
        ).fetchone()[0],
    }
    (dest / "build_stats.json").write_text(json.dumps(stats, indent=2) + "\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=("index", "pool", "encode", "publish"))
    p.add_argument("--scratch", required=True, type=Path)
    p.add_argument("--encoder", type=Path)
    p.add_argument("--out", type=Path)
    a = p.parse_args()
    if a.action in ("encode", "publish") and a.encoder is None:
        p.error("--encoder is required")
    if a.action == "publish" and a.out is None:
        p.error("--out is required")
    db = duckdb.connect(str(a.scratch / "selection.duckdb"))
    db.execute("SET threads=6")
    db.execute("SET memory_limit='6GB'")
    if a.action == "index":
        index(db, a.scratch)
    elif a.action == "pool":
        pool(db, a.scratch)
    elif a.action == "encode":
        encode(a.scratch, a.encoder.resolve())
    else:
        if a.out.exists():
            p.error("--out already exists")
        a.out.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=a.out.parent) as tmp:
            result = Path(tmp) / "dataset"
            publish(db, a.scratch, result, a.encoder.resolve())
            result.rename(a.out)
