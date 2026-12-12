"""Fit a field confirmation forest. The labels must identify individual values.

python3 cmd/secvec-http-value/fit.py values.bin output --ablate
Use the same source partitions across all carriers of a value.
"""

import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "secvec-http-param"))
from train import (
    np,
    sklearn,
    export,
    calibrate,
    metrics,
    HistGradientBoostingClassifier,
)

WIDTH = 160
ROW = np.dtype(
    [("split", "u1"), ("label", "u1"), ("reserved", "<u2"), ("x", "<f4", WIDTH)]
)


def fit(data, columns, name, directory):
    tr, ca, va = data
    clf = HistGradientBoostingClassifier(
        max_iter=112,
        learning_rate=0.125,
        max_depth=5,
        max_leaf_nodes=20,
        l2_regularization=3,
        min_samples_leaf=24,
        max_bins=128,
        early_stopping=False,
        random_state=70,
    )
    clf.fit(tr["x"][:, columns], tr["label"])
    margins = clf.decision_function(ca["x"][:, columns])
    cuts = calibrate(ca["label"], margins)
    scores = clf.decision_function(va["x"][:, columns])
    path = directory / (name + ".svhf")
    export(path, clf, WIDTH, cuts, columns, b"SVHVAL01")
    usage = [0] * WIDTH
    for (tree,) in clf._predictors:
        for node in tree.nodes:
            if not node["is_leaf"]:
                usage[columns[node["feature_idx"]]] += 1
    result = dict(
        cuts=cuts,
        splits=usage,
        sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
        validation_margins_sha256=hashlib.sha256(
            scores.astype("<f8").tobytes()
        ).hexdigest(),
        calibration=metrics(ca["label"], margins, cuts),
        validation=metrics(va["label"], scores, cuts),
    )
    for key, mask in [("cookie", va["x"][:, 92] > 0), ("decoded", va["x"][:, 128] > 0)]:
        if len(np.unique(va["label"][mask])) == 2:
            result[key] = dict(
                counts=np.bincount(va["label"][mask]).tolist(),
                **metrics(va["label"][mask], scores[mask], cuts),
            )
    print(name, result["validation"], cuts, flush=True)
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("rows", type=Path)
    p.add_argument("directory", type=Path)
    p.add_argument("--ablate", action="store_true")
    a = p.parse_args()
    if a.rows.stat().st_size % ROW.itemsize:
        p.error("truncated input")
    rows = np.fromfile(a.rows, dtype=ROW)
    if (
        np.any(rows["split"] > 2)
        or np.any(rows["label"] > 1)
        or np.any(rows["reserved"])
        or not np.isfinite(rows["x"]).all()
    ):
        p.error("invalid examples")
    parts = [rows[rows["split"] == i] for i in range(3)]
    counts = [np.bincount(x["label"], minlength=2).tolist() for x in parts]
    if min(map(min, counts)) == 0 or counts[1][0] < 1000 or counts[1][1] < 200:
        p.error("insufficient split support")
    a.directory.mkdir(parents=True, exist_ok=True)
    variants = {"value": list(range(WIDTH))}
    if a.ablate:
        variants.update(
            prefix=list(range(96)),
            structure=list(range(128)),
            delta=list(range(96)) + list(range(128, WIDTH)),
        )
    report = dict(
        sklearn=sklearn.__version__,
        numpy=np.__version__,
        counts=counts,
        rows_sha256=hashlib.sha256(a.rows.read_bytes()).hexdigest(),
        variants={
            name: fit(parts, cols, name, a.directory) for name, cols in variants.items()
        },
    )
    (a.directory / "value.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
