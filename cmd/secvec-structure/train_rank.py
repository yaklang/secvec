"""Fit an optional payload ranker using a private SVSP0003 export.

Run secvec-structure -mode payload -sequence on framed fit and calibration
records. Pass its binary output and a parallel UTF-8 JSONL manifest to this
script. Each line requires id, sha256, role, y and group. Assign a single
group to linked originals, derivatives and other indivisible components.
Use role "fit" with a nonnegative fold number and a balance stratum (family
for positives, source for negatives). Use role "calibrate" for disjoint
benign references. Keep the development and acceptance streams separate.

Requires Python 3.10+, NumPy and scikit-learn with histogram boosting
max_features support. Use the same package versions for exact reproduction.
Example with one fixed split and random seed

    python3 train_rank.py features.bin fit.jsonl candidate.svpr --preset pairs
    secvec-replay -mode payload -payload-rank candidate.svpr < dev.frames

Output is a ranking forest. Its score has no deployment prior. Calibration
cuts are empirical and do not establish out-of-sample error rates.
"""

import argparse
import hashlib
import json
import math
import struct
from pathlib import Path

import numpy as np
import sklearn
from sklearn.ensemble import HistGradientBoostingClassifier
from threadpoolctl import threadpool_limits

WIDTH = 88 + 96
ROLE_WIDTH = WIDTH + 32 + 32
LEX = tuple(range(88))
RAW = tuple(range(88 + 16, 88 + 32))
PRIMARY = tuple(range(88 + 48, 88 + 64))
CHANGE = tuple(range(88 + 72, 88 + 80))
PRESETS = {
    "lexical": LEX,
    "ordered": LEX + RAW,
    "pairs": LEX + RAW + PRIMARY + CHANGE,
    "statistics": LEX + RAW + PRIMARY + tuple(range(88 + 80, 88 + 88)),
    "primary": LEX + tuple(range(88 + 32, 88 + 64)) + CHANGE,
    # Match the feature count and random feature sampling of pairs. The
    # fixed zero has no wire coordinate and must never appear in a tree.
    "no-confirm": LEX[:82] + LEX[83:] + (None,) + RAW + PRIMARY + CHANGE,
    "full": tuple(range(WIDTH)),
}


def read_rows(path, manifest, *, with_digests=False, roles=False, joint=False):
    """Read one explicit schema. Every coordinate comes from the same winner."""
    if joint:
        roles = True
    magic = b"SVSP0028" if roles else b"SVSP0003"
    layout = [
        ("meta", "<u4", 8),
        ("digest", "V32"),
        ("lex", "<f4", 128),
        ("grammar", "<f4", (2, 128)),
    ]
    if roles:
        layout.append(("inner", "<f4", (2, 32)))
    layout.append(("seq", "<f4", (2, 96)))
    if roles:
        layout.extend([("markup", "<f4", (2, 144)), ("sql", "<f4", (2, 176))])
    dtype = np.dtype(layout)
    with path.open("rb") as stream:
        if stream.read(8) != magic or (path.stat().st_size - 8) % dtype.itemsize:
            raise ValueError(f"expected whole {magic.decode()} records")
        rows = np.fromfile(stream, dtype)
    folds, labels, strata = [], [], []
    seen, groups = set(), {}
    with manifest.open(encoding="utf-8") as lines:
        for row, line in zip(rows, lines, strict=True):
            item = json.loads(line)
            digest = row["digest"].tobytes().hex()
            i, size, flags, count, observed, limited, retained, winner = row["meta"]
            if (
                item["sha256"] != digest
                or type(item["id"]) is not int
                or item["id"] != i
            ):
                raise ValueError("row identity mismatch")
            if digest in seen:
                raise ValueError("duplicate content")
            seen.add(digest)
            if (
                size == 0
                or flags > 3
                or limited > count
                or not winner < count == observed
                or retained != 1
                or row["seq"][0, 92] != 1
            ):
                raise ValueError("missing winner or incomplete detection")
            y, role, group = item["y"], item["role"], item["group"]
            if (
                type(y) is not int
                or y not in (0, 1)
                or not isinstance(group, str)
                or not group
            ):
                raise ValueError("expected binary truth and a nonempty group")
            if role == "fit":
                fold, stratum = item["fold"], item["stratum"]
                if (
                    type(fold) is not int
                    or not 0 <= fold < 64
                    or not isinstance(stratum, str)
                    or not stratum
                ):
                    raise ValueError("invalid fit assignment")
            elif role == "calibrate" and y == 0:
                fold, stratum = -1, ""
            else:
                raise ValueError("only fit and benign calibration rows allowed")
            if groups.setdefault(group, fold) != fold:
                raise ValueError("component crosses partitions")
            folds.append(fold)
            labels.append(y)
            strata.append(stratum)
    x = np.column_stack((rows["lex"][:, :88], rows["seq"][:, 0]))
    if roles:
        if not (
            np.all(rows["markup"][:, 0, 0] == 1) and np.all(rows["sql"][:, 0, 32] == 1)
        ):
            raise ValueError("missing raw role observation")
        x = np.column_stack((x, rows["markup"][:, 0, 4:36], rows["sql"][:, 0, :32]))
    if joint:
        import joint_features

        x = joint_features.documents(rows)
    if not len(rows) or not np.isfinite(x).all():
        raise ValueError("expected finite, nonempty training observations")
    data = x, np.asarray(labels), np.asarray(folds), np.asarray(strata)
    if with_digests:
        return (*data, [k.tobytes().hex() for k in rows["digest"]])
    return data


def balance(y, strata):
    """Inverse square-root frequency within each class, fit rows only."""
    wt = np.ones(len(y))
    for label, mass in ((0, 1), (1, 10)):
        ix = y == label
        if not ix.any():
            raise ValueError("each training fold complement needs both classes")
        _, inverse, counts = np.unique(
            strata[ix], return_inverse=True, return_counts=True
        )
        u = 1 / np.sqrt(counts[inverse])
        u = np.clip(u / np.median(u), 0.25, 4.0)
        wt[ix] = u / u.mean() * mass
    return wt / wt.mean()


def project(x, preset):
    columns = PRESETS[preset]
    return np.column_stack(
        [x[:, j] if j is not None else np.zeros(len(x), "f4") for j in columns]
    )


def learn(x, y, strata, seed):
    weights = balance(y, strata)
    return HistGradientBoostingClassifier(
        max_iter=64,
        l2_regularization=0.8,
        max_leaf_nodes=13,
        max_depth=5,
        min_samples_leaf=7,
        learning_rate=0.115,
        early_stopping=False,
        random_state=seed,
        max_features=0.9,
        max_bins=96,
    ).fit(x, y, sample_weight=weights)


def fit(x, y, fold, strata, preset, seed):
    a = project(x, preset)
    train = fold >= 0
    held = ~train
    blocks = np.unique(fold[train])
    if len(blocks) < 2 or not held.any() or y[held].any():
        raise ValueError("expected multiple fit folds and separate benign calibration")
    margin = np.full(len(y), np.nan)
    for block in [*blocks, -1]:
        select = train & (fold != block)
        test = fold == block
        model = learn(a[select], y[select], strata[select], seed)
        margin[test] = model.decision_function(a[test])
    if not np.isfinite(margin).all():
        raise ValueError("nonfinite margin")
    # Include ties at the two out-of-fold positive order statistics.
    # Exclude ties at the negative tail to keep the empirical 0.1% cap.
    pos = np.sort(margin[train & (y == 1)])
    neg = np.sort(margin[held])[::-1]
    decision = float(pos[len(pos) * 3 // 100])
    # When the references are already well separated the high band
    # can start at the decision cut. Never weaken the reference cap.
    cuts = (
        float(pos[len(pos) // 100]),
        decision,
        max(decision, math.nextafter(float(neg[len(neg) // 1000]), math.inf)),
    )
    return model, cuts, margin


def encode(model, columns, cuts, *, magic=b"SVPRNK01", width=WIDTH):
    """Map a selected subspace back to the consuming forest's columns."""
    data = bytearray(
        struct.pack(
            "<8sHHdddd",
            magic,
            width,
            model.n_iter_,
            model._baseline_prediction.item(),
            *cuts,
        )
    )
    for (tree,) in model._predictors:
        data.extend(struct.pack("<B", len(tree.nodes)))
        for node in tree.nodes:
            if node["is_categorical"]:
                raise ValueError("categorical split")
            if node["is_leaf"]:
                values = 255, 0, 0, node["value"]
            else:
                index = columns[node["feature_idx"]]
                if index is None or not 0 <= index < width:
                    raise ValueError("split outside target schema")
                values = index, node["left"], node["right"], node["num_threshold"]
            data.extend(struct.pack("<BBBd", *values))
    return bytes(data) + hashlib.sha256(data).digest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("features", type=Path)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--seed", type=int, default=86)
    parser.add_argument("--preset", choices=PRESETS, default="statistics")
    args = parser.parse_args()
    x, y, folds, strata = read_rows(args.features, args.manifest)
    with threadpool_limits(limits=1):
        model, cuts, margin = fit(x, y, folds, strata, args.preset, args.seed)
    data = encode(model, PRESETS[args.preset], cuts)
    with args.output.open("xb") as out:
        out.write(data)
    print(
        json.dumps(
            {
                "schema": "SVPRNK01",
                "sklearn": sklearn.__version__,
                "numpy": np.__version__,
                "sha256": hashlib.sha256(data).hexdigest(),
                "seed": args.seed,
                "preset": args.preset,
                "folds": len(set(folds[folds >= 0])),
                "fit": int((folds >= 0).sum()),
                "fit_positive": int(y.sum()),
                "calibration": int((folds < 0).sum()),
                "margin_cuts": cuts,
                "oof_positive_hits": [
                    int(((margin >= t) & (y == 1)).sum()) for t in cuts
                ],
                "calibration_hits": [
                    int(((margin >= t) & (folds < 0)).sum()) for t in cuts
                ],
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
