"""Train a 336-coordinate HTTP content ranker on originals and their fields.

Supply SVSP0028 parents as in train_role_rank.py. Prepare neutral fit
requests and their annotations as in train_field_rank.py. For these
requests also enable -markup-relations and -sql-roles to produce
SVSK0001 with option mask 115. Exclude incomplete, conflicting or
unattested bindings before training. No request label, target role,
request model output or selection rank enters the joint projection.

    python3 train_joint_rank.py parents.bin fit.jsonl fields.bin fields.jsonl out.svjr
    secvec-replay -result -capture complete -joint-rank out.svjr < development.frames

Each parent retains its full weight across any number of carrier views.
The support cut is a low order statistic on the weakest out-of-fold
positive view per parent. Calibration inputs are disjoint benign documents
for reporting only. No attack prevalence or operational prior is implied.
"""

import argparse
import hashlib
import json
import struct
from pathlib import Path

import lightgbm as lgb
import numpy as np
from threadpoolctl import threadpool_limits

import joint_features as features
import train_field_rank as field
import train_rank as base
import train_role_rank as role


def parent_weights(parent, original, y, strata):
    """Split mass equally between the source and its set of eligible siblings."""
    ids, index, counts = np.unique(parent, return_inverse=True, return_counts=True)
    n = counts[index]
    if not np.array_equal(np.sort(parent[original]), ids):
        raise ValueError("expected exactly one original per training parent")
    wt = np.ones(len(parent))
    wt[~original] = 0.5 / (n[~original] - 1)
    wt[original & (n > 1)] = 0.5
    return wt * base.balance(y[ids], strata[ids])[index]


def design(parent_data, field_data):
    x, y, fold, strata, _ = parent_data
    values, owners = field_data
    train = np.flatnonzero(fold >= 0)
    if (
        x.shape != (len(y), features.WIDTH)
        or values.shape != (len(owners), features.WIDTH)
        or not np.isin(y, [0, 1]).all()
        or not np.isfinite(x).all()
        or not np.isfinite(values).all()
    ):
        raise ValueError("expected finite joint projections with binary labels")
    if (
        not len(owners)
        or np.any(owners < 0)
        or np.any(owners >= len(x))
        or np.any(fold[owners] < 0)
    ):
        raise ValueError("expected eligible fit renderings")
    if len(np.unique(fold[train])) < 2 or len(train) == len(x) or y[fold < 0].any():
        raise ValueError("expected multiple fit folds and disjoint benign calibration")
    return (
        np.vstack([x[train], values]),
        np.r_[train, owners],
        len(train),
        y,
        fold,
        strata,
        x[fold < 0],
    )


def fit(data, seed, large):
    x, parent, n, y, fold, strata, cal = data
    blocks = fold[parent]
    original = np.arange(len(x)) < n
    margin = np.full(len(x), np.nan)
    params = role.parameters(seed, large)
    for block in [*np.unique(blocks), -1]:
        use = blocks != block
        weights = parent_weights(parent[use], original[use], y, strata)
        batch = lgb.Dataset(x[use], label=y[parent[use]].astype("f8"), weight=weights)
        model = lgb.train(params, batch, num_boost_round=160 if large else 64)
        if block >= 0:
            margin[~use] = model.predict(x[~use], raw_score=True, num_threads=1)
    neg = model.predict(cal, raw_score=True, num_threads=1)
    if not np.isfinite(margin).all() or not np.isfinite(neg).all():
        raise ValueError("missing or nonfinite margins")
    low = np.full(len(y), np.inf)
    np.minimum.at(low, parent, margin)
    pos = np.sort(low[y == 1])
    # The content support cut is used only for corroboration. No
    # standalone alarm or blocking cut is inferred for this forest.
    weak = float(pos[len(pos) // 100])
    return model, weak, margin, neg, pos


def train(parent_data, field_data, seeds, large):
    if len(seeds) not in (1, 3, 5) or len(set(seeds)) != len(seeds):
        raise ValueError("expected one, three or five distinct seeds")
    data = design(parent_data, field_data)
    stats = []
    body = bytearray(struct.pack("<8sI", b"SVJRNK01", len(seeds)))
    for seed in seeds:
        model, weak, _, neg, pos = fit(data, seed, large)
        blob = field.encode_booster(
            model,
            (weak, weak, weak),
            b"SVJROL01",
            features.WIDTH,
            range(features.WIDTH),
        )
        body.extend(struct.pack("<I", len(blob)))
        body.extend(blob)
        stats.append(
            {
                "seed": seed,
                "trees": model.num_trees(),
                "support_cut": weak,
                "positive_parents_supported": int((pos >= weak).sum()),
                "benign_references_supported": int((neg >= weak).sum()),
            }
        )
    return field.seal(body), stats


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ("parents", "manifest", "requests", "fields", "output"):
        p.add_argument(arg, type=Path)
    p.add_argument("--seeds", nargs="+", type=int, default=[86, 802, 464, 71, 12])
    p.add_argument(
        "--small",
        action="store_true",
        help="64 rounds with 13 leaves instead of 160 rounds with 31 leaves",
    )
    args = p.parse_args()
    data = base.read_rows(args.parents, args.manifest, with_digests=True, joint=True)
    fields = field.read_fields(args.requests, args.fields, data[4], data[2], joint=True)
    with threadpool_limits(limits=1):
        blob, stats = train(data, fields, args.seeds, not args.small)
    with args.output.open("xb") as f:
        f.write(blob)
    _, y, fold, _, _ = data
    print(
        json.dumps(
            {
                "schema": "SVJRNK01",
                "lightgbm": lgb.__version__,
                "numpy": np.__version__,
                "width": features.WIDTH,
                "parents": int((fold >= 0).sum()),
                "positive_parents": int(y.sum()),
                "fields": len(fields[1]),
                "parents_with_fields": len(np.unique(fields[1])),
                "positive_fields": int(y[fields[1]].sum()),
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
