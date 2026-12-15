"""Fit a separate payload ranker on raw element relations and SQL roles.

Use secvec-structure -mode payload -sequence -inner-languages all
-markup-relations -sql-roles to produce SVSP0028. Supply the same unique
fit and disjoint calibration manifest as train_rank.py. Do not include
development, diagnostic or acceptance rows. Match the base classifier
and segment selection between export and replay.

    python3 train_role_rank.py features.bin fit.jsonl model.svpr --preset both
    secvec-replay -mode payload -payload-rank model.svpr < development.frames

Compare presets with identical data, seeds and capacity. The control uses
128 inputs, each single-role ablation 160, and both 192. The wire width
also reserves unused coordinates of SequenceVector. This offline tool
needs NumPy, scikit-learn and LightGBM. Cuts describe this sample only.
"""

import argparse
import hashlib
import json
import math
import struct
from pathlib import Path

import lightgbm as lgb
import numpy as np
from threadpoolctl import threadpool_limits

import train_rank as base
from train_field_rank import encode_booster, seal

CONTROL = base.PRESETS["statistics"]
ELEMENTS = tuple(range(base.WIDTH, base.WIDTH + 32))
PREDICATES = tuple(range(base.WIDTH + 32, base.ROLE_WIDTH))
PRESETS = {
    "control": CONTROL,
    "markup": CONTROL + ELEMENTS,
    "sql": CONTROL + PREDICATES,
    "both": CONTROL + ELEMENTS + PREDICATES,
}


def parameters(seed, large):
    return {
        "objective": "cross_entropy",
        "num_leaves": 31 if large else 13,
        "max_depth": 7 if large else 5,
        "min_data_in_leaf": 7,
        "max_bin": 96,
        "learning_rate": 0.08 if large else 0.115,
        "feature_fraction_bynode": 0.90,
        "lambda_l2": 0.8,
        "num_threads": 1,
        "force_col_wise": True,
        "deterministic": True,
        "seed": seed,
        "verbosity": -1,
    }


def fit(x, y, fold, strata, seed, large):
    """Fit each block without its own examples or calibration references."""
    params = parameters(seed, large)
    train = fold >= 0
    blocks = np.unique(fold[train])
    if len(blocks) < 2 or train.all() or y[~train].any():
        raise ValueError("expected multiple fit folds and separate benign calibration")
    margin = np.full(len(y), np.nan)
    for block in [*blocks, -1]:
        use = train & (fold != block)
        hold = fold == block
        data = lgb.Dataset(
            x[use], label=y[use].astype("f8"), weight=base.balance(y[use], strata[use])
        )
        model = lgb.train(params, data, num_boost_round=160 if large else 64)
        margin[hold] = model.predict(x[hold], raw_score=True, num_threads=1)
    if not np.isfinite(margin).all():
        raise ValueError("missing or nonfinite margin")
    pos = np.sort(margin[train & (y == 1)])
    neg = np.sort(margin[~train])[::-1]
    weak = float(pos[len(pos) // 100])
    decision = float(pos[len(pos) * 3 // 100])
    high = max(decision, math.nextafter(float(neg[len(neg) // 1000]), math.inf))
    return model, (weak, decision, high), margin


def train(data, preset, seeds, large):
    if len(seeds) not in (1, 3, 5) or len(set(seeds)) != len(seeds):
        raise ValueError("expected one, three or five distinct seeds")
    x, y, fold, strata = data
    columns = PRESETS[preset]
    a = np.ascontiguousarray(x[:, columns])
    body = bytearray(struct.pack("<8sI", b"SVPRNK02", len(seeds)))
    stats = []
    for seed in seeds:
        model, cuts, margin = fit(a, y, fold, strata, seed, large)
        blob = encode_booster(model, cuts, b"SVPROL01", base.ROLE_WIDTH, columns)
        body.extend(struct.pack("<I", len(blob)))
        body.extend(blob)
        stats.append(
            {
                "seed": seed,
                "trees": model.num_trees(),
                "cuts": cuts,
                "oof_positive_hits": [
                    int(((margin >= c) & (y == 1)).sum()) for c in cuts
                ],
                "calibration_hits": [
                    int(((margin >= c) & (fold < 0)).sum()) for c in cuts
                ],
            }
        )
    return seal(body), stats


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("features", type=Path)
    p.add_argument("manifest", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--preset", choices=PRESETS, default="both")
    p.add_argument("--seeds", nargs="+", type=int, default=[86, 464, 802, 71, 12])
    p.add_argument(
        "--large",
        action="store_true",
        help="160 rounds with 31 leaves instead of 64 rounds with 13 leaves",
    )
    args = p.parse_args()
    data = base.read_rows(args.features, args.manifest, roles=True)
    with threadpool_limits(limits=1):
        blob, stats = train(data, args.preset, args.seeds, args.large)
    with args.output.open("xb") as f:
        f.write(blob)
    _, y, fold, _ = data
    print(
        json.dumps(
            {
                "schema": "SVPRNK02",
                "lightgbm": lgb.__version__,
                "numpy": np.__version__,
                "preset": args.preset,
                "large": args.large,
                "columns": len(PRESETS[args.preset]),
                "fit": int((fold >= 0).sum()),
                "positive": int(y.sum()),
                "calibration": int((fold < 0).sum()),
                "folds": len(set(fold[fold >= 0])),
                "replicas": stats,
                "sha256": hashlib.sha256(blob).hexdigest(),
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
