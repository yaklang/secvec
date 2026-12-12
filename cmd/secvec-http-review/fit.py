"""Train an abstaining second stage from the output of secvec-http-review.

Feed a single JSONL stream with all three partitions to the Go extractor.
Keep related sites, routes and decoded values together upstream. This extra
purge catches exact repeated value vectors even in different HTTP contexts.
"""

import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "secvec-http-param"))
from train import HistGradientBoostingClassifier, export, np, sklearn

WIDTH = 192
ROW = np.dtype(
    [
        ("split", "u1"),
        ("label", "u1"),
        ("permissions", "u1"),
        ("reserved", "u1"),
        ("request", "<u4"),
        ("x", "<f4", WIDTH),
    ]
)


def starts(rows):
    return np.flatnonzero(np.r_[True, rows["request"][1:] != rows["request"][:-1]])


def partitions(rows):
    if (
        not len(rows)
        or np.any(rows["split"] > 2)
        or np.any(rows["label"] > 1)
        or np.any(rows["permissions"] > 2)
        or np.any(rows["reserved"])
        or not np.isfinite(rows["x"]).all()
        or np.any(rows["request"] == 0)
        or np.any(rows["request"][1:] < rows["request"][:-1])
    ):
        raise ValueError("invalid or unordered review records")
    same = rows["request"][1:] == rows["request"][:-1]
    for k in ("label", "split"):
        if np.any(same & (rows[k][1:] != rows[k][:-1])):
            raise ValueError("inconsistent request group")
    blocked = set()
    parts = []
    for i in (2, 1, 0):
        data = rows[rows["split"] == i]
        ids = data["request"]
        keys = [x[:160].tobytes() for x in data["x"]]
        # Purge whole requests. Discarding a sibling would invalidate a pass.
        drop = {r for r, k in zip(ids, keys) if k in blocked}
        blocked.update(keys)
        if i == 0 and len(ids):
            # Request labels cannot identify the responsible field in
            # multi-cue positives. Use them only for end-to-end evaluation.
            idx = starts(data)
            many = np.diff(np.r_[idx, len(ids)]) > 1
            drop.update(ids[idx[many & (data["label"][idx] == 1)]])
        part = data[~np.isin(ids, list(drop))]
        if not len(part) or len(np.unique(part["label"])) != 2:
            raise ValueError("each isolated partition needs both labels")
        parts.append(part)
    return parts[::-1]


def reduce_scores(rows, margins):
    """Match DetectInto. Every cue must pass. One confirmed alert is enough."""
    idx = starts(rows)
    low = np.maximum.reduceat(np.where(rows["permissions"] & 1, margins, np.inf), idx)
    high = np.maximum.reduceat(np.where(rows["permissions"] & 2, margins, -np.inf), idx)
    return rows["label"][idx], low, high


def cuts(aggregated):
    y, low, high = aggregated
    positives = low[(y == 1) & np.isfinite(low)]
    negatives = high[(y == 0) & np.isfinite(high)]
    if len(positives) == 0 or len(negatives) == 0:
        raise ValueError("calibration needs examples of both possible errors")
    # Abstain beyond the most extreme observed error in each direction.
    # These are margins, not posterior probabilities or deployment FPRs.
    return (
        min(-2.0, float(positives.min()) - 0.5),
        0.0,
        max(4.5, float(negatives.max()) + 0.4),
    )


def counts(scores, thresholds):
    y, low, high = scores
    passed, alerted = low < thresholds[0], high >= thresholds[2]
    if np.any(passed & alerted):
        raise ValueError("inconsistent gates")
    return {
        k: np.bincount(y[m], minlength=2).tolist()
        for k, m in (
            ("pass", passed),
            ("review", ~(passed | alerted)),
            ("alert", alerted),
            ("pass_eligible", np.isfinite(low)),
            ("alert_eligible", np.isfinite(high)),
        )
    }


def fit(parts, name, columns, out):
    tr, cal, val = parts
    model = HistGradientBoostingClassifier(
        max_iter=80,
        learning_rate=0.12,
        max_depth=5,
        max_leaf_nodes=12,
        min_samples_leaf=10,
        max_bins=64,
        l2_regularization=1.5,
        early_stopping=False,
        random_state=72,
    )
    model.fit(tr["x"][:, columns], tr["label"])
    ca = reduce_scores(cal, model.decision_function(cal["x"][:, columns]))
    thresholds = cuts(ca)
    margins = model.decision_function(val["x"][:, columns])
    dest = out / (name + ".svhf")
    export(dest, model, WIDTH, thresholds, columns, b"SVHREV01")
    return dict(
        cuts=thresholds,
        sha256=hashlib.sha256(dest.read_bytes()).hexdigest(),
        calibration=counts(ca, thresholds),
        validation=counts(reduce_scores(val, margins), thresholds),
        validation_margins_sha256=hashlib.sha256(
            margins.astype("<f8").tobytes()
        ).hexdigest(),
    )


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("input", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--ablate", action="store_true")
    a = p.parse_args()
    if a.input.stat().st_size % ROW.itemsize:
        p.error("partial review record")
    rows = np.fromfile(a.input, dtype=ROW)
    parts = partitions(rows)
    variants = {"review": list(range(WIDTH))}
    if a.ablate:
        variants.update(
            prefix=list(range(96)), value=list(range(160)), window=list(range(168))
        )
    a.output.mkdir(parents=True, exist_ok=True)
    report = dict(
        sklearn=sklearn.__version__,
        numpy=np.__version__,
        input_sha256=hashlib.sha256(rows.tobytes()).hexdigest(),
        field_counts=[np.bincount(x["label"], minlength=2).tolist() for x in parts],
        variants={k: fit(parts, k, cols, a.output) for k, cols in variants.items()},
    )
    (a.output / "review.json").write_text(json.dumps(report, indent=2) + "\n")
    print(report["field_counts"], report["variants"]["review"])


if __name__ == "__main__":
    main()
