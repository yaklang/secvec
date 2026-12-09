"""Audit a published numerical WAF corpus, including every feature signature."""

import argparse
import hashlib
import json
from pathlib import Path

import duckdb
import numpy as np
import pyarrow.parquet as pq

SPLITS = ("train", "calibration", "test", "external")


def audit(root):
    paths = [root / (split + ".parquet") for split in SPLITS]
    db = duckdb.connect()
    db.read_parquet([str(path) for path in paths]).create_view("data")

    def rows(query):
        result = db.execute(query)
        return [
            dict(zip([column[0] for column in result.description], row))
            for row in result.fetchall()
        ]

    def scalar(query):
        return db.execute(query).fetchone()[0]

    by_split = rows("""select split, count(*) as requests, count_if(label=1) as anomalous,
        count_if(label=0) as normal, count(distinct route_group) as routes,
        count(distinct feature_id64) as distinct_64d, count(distinct feature_id128) as distinct_128d,
        count(distinct feature_id256) as distinct_256d, count_if(family is not null and label=1) as named_anomalies,
        count_if(content_type <> '') as with_media_type, count_if(body_bytes>0) as with_body,
        count_if(query_count>0) as with_query, count_if(route_seen_in_train) as routes_seen_rows
        from data group by split order by split""")
    for column in ("feature_id64", "feature_id128", "feature_id256", "request_id"):
        if scalar(f"""select count(*) from (select {column} from data group by {column}
                        having count(distinct split)>1)"""):
            raise ValueError(f"cross-partition overlap in {column}")
    if scalar("""select count(*)-least(count(distinct request_id),count(distinct feature_id256))
                 from data"""):
        raise ValueError("duplicate request or wide vector")
    if scalar("""select count(*) from (select route_group from data where split<>'external'
                 group by route_group having count(distinct split)>1)"""):
        raise ValueError("main partitions share route templates")
    if scalar("""select count(*) from data d where route_seen_in_train <>
                 exists(select 1 from data t where t.split='train' and t.route_group=d.route_group)"""):
        raise ValueError("incorrect route overlap flag")
    if scalar("""select count(*) from data where (split='train' and upstream_split<>'train')
                 or label not in (0,1) or label is null"""):
        raise ValueError("invalid fit partition or binary label")
    if scalar("""select count(*) from (select origin from data where source='openappsec'
                 group by origin having bool_or(split='external') and bool_or(split<>'external'))"""):
        raise ValueError("reserved open-appsec capture appeared in a main partition")
    numeric = {}
    for split, path in zip(SPLITS, paths):
        pf = pq.ParquetFile(path)
        if {"target", "body", "headers", "host"} & set(pf.schema_arrow.names):
            raise ValueError("unexpected raw request columns")
        total = 0
        nz = np.zeros(256, dtype=np.int64)
        lo = np.full(256, np.inf)
        hi = np.full(256, -np.inf)
        for batch in pf.iter_batches(
            batch_size=8192,
            columns=[
                "split",
                "features",
                "feature_id64",
                "feature_id128",
                "feature_id256",
            ],
        ):
            if set(batch.column("split").to_pylist()) != {split}:
                raise ValueError(f"misfiled rows in {split}")
            x = (
                batch.column("features")
                .values.to_numpy()
                .reshape(-1, 256)
                .astype("<f4", copy=False)
            )
            if not np.isfinite(x).all() or np.any(x[:, 128:192]):
                raise ValueError("non-finite or unobserved transport coordinates")
            total += len(x)
            nz += np.count_nonzero(x, axis=0)
            lo = np.minimum(lo, np.min(x, axis=0))
            hi = np.maximum(hi, np.max(x, axis=0))
            for dim in (64, 128, 256):
                actual = [hashlib.sha256(row[:dim]).digest()[:16] for row in x]
                if actual != batch.column(f"feature_id{dim}").to_pylist():
                    raise ValueError(f"incorrect {dim}d signatures in {split}")
        numeric[split] = {
            "rows": total,
            "nonzero_by_dimension": nz.tolist(),
            "constant_dimensions": np.flatnonzero(lo == hi).tolist(),
            "minimum": lo.tolist(),
            "maximum": hi.tolist(),
        }
    return {
        "partitions": by_split,
        "by_source": rows("""select split,source,count_if(label=0) as normal,count_if(label=1) as anomalous
                           from data group by split,source order by split,source"""),
        "families": rows("""select split,source,family,count(*) as rows from data where label=1
                           group by split,source,family order by split,source,family"""),
        "numeric": numeric,
        "cross_partition_signatures": {"request_id": 0, "64d": 0, "128d": 0, "256d": 0},
        "shared_main_route_groups": 0,
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dataset", required=True, type=Path)
    p.add_argument("--out", required=True, type=Path)
    args = p.parse_args()
    args.out.write_text(
        json.dumps(audit(args.dataset), indent=2, allow_nan=False) + "\n"
    )
