"""Compare two bundled WAF profiles through Go on identical, ordered HTTP observations."""

import argparse
import base64
import json
import subprocess
import tempfile
from pathlib import Path

import numpy as np
import orjson
import pyarrow.parquet as pq
from quality_train import counts
from recall_data import META, WIRE, align_wire, historical_inputs
from train import SPLITS


def go_decisions(encoder, profile, wire, scratch):
    with tempfile.TemporaryFile(dir=scratch) as out:
        with wire.open("rb") as source:
            subprocess.run(
                [str(encoder), "score", "-model", str(profile)],
                stdin=source,
                stdout=out,
                check=True,
            )
        out.seek(0)
        return np.fromiter((orjson.loads(row)["anomalous"] for row in out), dtype=bool)


def compare(meta, pools, args, scratch):
    raw = scratch / "aligned.parquet"
    align_wire(meta, pools, raw)
    wire = scratch / "requests.jsonl"
    with wire.open("wb") as f:
        for batch in pq.ParquetFile(raw).iter_batches(
            batch_size=2048, columns=list(WIRE)
        ):
            for method, target, media, body in zip(
                *(col.to_pylist() for col in batch.columns)
            ):
                f.write(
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
    y = meta["label"].to_numpy()
    family = np.array(meta["family"].to_pylist(), dtype=object)
    before, after = [
        go_decisions(args.encoder, p, wire, scratch) for p in (args.before, args.after)
    ]
    if len(before) != len(y) or len(after) != len(y):
        raise ValueError("incomplete Go scoring stream")
    return {
        "before": counts(y, before),
        "after": counts(y, after),
        "newly_detected": int((~before & after & (y == 1)).sum()),
        "lost_detections": int((before & ~after & (y == 1)).sum()),
        "families": {
            k: {
                "before": int(before[family == k].sum()),
                "after": int(after[family == k].sum()),
                "total": int((family == k).sum()),
            }
            for k in ("xss", "ssrf")
        },
    }


def evaluate(args):
    seen = set()
    results = {}
    with tempfile.TemporaryDirectory() as tmp:
        scratch = Path(tmp)
        for split in SPLITS:
            meta, *_ = historical_inputs(args.base, args.quality, split, seen)
            if split in ("test", "external"):
                results[split] = compare(
                    meta,
                    [args.pool, args.quality_stage / "extra-raw.parquet"],
                    args,
                    scratch,
                )
        for split in ("supplement_test", "challenge"):
            meta = pq.read_table(
                args.quality / "supplement.parquet",
                filters=[("split", "=", split)],
                columns=list(META),
            )
            results[split] = compare(
                meta, [args.quality_stage / "extra-raw.parquet"], args, scratch
            )
        if args.wamm_source:
            for split, path in [
                ("blind", args.quality / "blind.parquet"),
                ("prospective", args.delta / "prospective.parquet"),
            ]:
                meta = pq.read_table(path, columns=list(META))
                results[split] = compare(meta, [args.wamm_source], args, scratch)
        if args.waf_source:
            meta = pq.read_table(
                args.delta / "http.parquet",
                filters=[("split", "=", "external")],
                columns=list(META),
            )
            results["new_http_holdout"] = compare(
                meta, [args.waf_source], args, scratch
            )
    return results


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for k in ("base", "quality", "quality-stage", "pool", "delta", "encoder"):
        p.add_argument("--" + k, type=Path, required=True)
    p.add_argument(
        "--before",
        type=Path,
        default=Path(__file__).with_name("waf-cascade-low-fp.json"),
    )
    p.add_argument(
        "--after",
        type=Path,
        default=Path(__file__).with_name("waf-cascade-recall.json"),
    )
    p.add_argument("--wamm-source", type=Path)
    p.add_argument("--waf-source", type=Path)
    print(json.dumps(evaluate(p.parse_args()), indent=2))
