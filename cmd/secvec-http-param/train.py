"""Fit one HTTP field classifier per fixed prefix, using only local fields.

    go run ./cmd/secvec-http-param < labelled.jsonl > fields.bin
    python3 cmd/secvec-http-param/train.py fields.bin /tmp/secvec-models

Python dependencies are training-only (NumPy, scikit-learn 1.9.1). The
binary export is self-contained. Only the chosen model needs to be embedded.
"""
import argparse
import hashlib
import json
import os
import struct
from pathlib import Path

os.environ["OMP_NUM_THREADS"] = "1"
os.environ["OPENBLAS_NUM_THREADS"] = "1"

import numpy as np
import sklearn
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import average_precision_score, roc_auc_score

ROW = np.dtype([("split", "u1"), ("label", "u1"), ("reserved", "<u2"), ("x", "<f4", 128)])
WIDTHS = (88, 96, 104, 112, 120, 128)
GROUPS = {"role": 88, "shape": 96, "peers": 104, "evidence": 112, "sketch": 120}


def calibrate(y, margin):
    """Separate weak evidence, stand-alone and high precision operating points.

    On calibration fields allow up to 0.5% positive rejection below the
    review boundary, 0.5% benign alerts for the stand-alone decision,
    and 0.1% benign alerts for adding new alerts to an existing policy.
    Use strict order statistics so ties cannot exceed a budget.
    """
    negative = np.sort(margin[y == 0])[::-1]
    positive = np.sort(margin[y == 1])
    weak = positive[len(positive) // 200]
    decision = np.nextafter(negative[len(negative) // 200], np.inf)
    high = np.nextafter(negative[len(negative) // 1000], np.inf)
    return float(min(weak, decision)), float(decision), float(high)


def export(path, model, width, cuts, columns, magic=b"SVHTTP01"):
    # Keep the learned thresholds and leaves in double precision. In
    # particular, adjacent float32 inputs may straddle a histogram split.
    buf = bytearray(struct.pack("<8sHHdddd", magic, width, model.n_iter_,
                                model._baseline_prediction.item(), *cuts))
    for (tree,) in model._predictors:
        buf.extend(struct.pack("<B", len(tree.nodes)))
        for n in tree.nodes:
            if n["is_categorical"]:
                raise ValueError("categorical nodes are not supported")
            if n["is_leaf"]:
                node = (255, 0, 0, n["value"])
            else:
                node = (columns[n["feature_idx"]], n["left"], n["right"], n["num_threshold"])
            buf.extend(struct.pack("<BBBd", *node))
    path.write_bytes(buf + hashlib.sha256(buf).digest())


def metrics(y, margin, cuts):
    row = dict(auc=roc_auc_score(y, margin), ap=average_precision_score(y, margin))
    for name, cut in zip(("review", "decision", "high"), cuts):
        row[name] = dict(tp=int((margin[y == 1] >= cut).sum()),
                         fp=int((margin[y == 0] >= cut).sum()))
    return row


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("fields", type=Path)
    p.add_argument("directory", type=Path)
    p.add_argument("--drop-groups", type=int, choices=WIDTHS[1:],
                   help="also retrain this prefix once per omitted HTTP feature group")
    args = p.parse_args()
    if args.fields.stat().st_size % ROW.itemsize:
        p.error("truncated field record")
    rows = np.fromfile(args.fields, dtype=ROW)
    if (np.any(rows["split"] > 2) or np.any(rows["label"] > 1)
            or np.any(rows["reserved"]) or not np.isfinite(rows["x"]).all()):
        p.error("invalid field record")
    train, cal, valid = (rows[rows["split"] == i] for i in range(3))
    parts = [np.bincount(d["label"], minlength=2).tolist() for d in (train, cal, valid)]
    if min(min(c) for c in parts) < 1 or parts[1][0] < 1000 or parts[1][1] < 200:
        p.error("each split needs both labels and calibration needs at least 1000 negatives and 200 positives")
    args.directory.mkdir(parents=True, exist_ok=True)
    results = dict(sklearn=sklearn.__version__, numpy=np.__version__, counts=parts, variants={})
    experiments = [(str(w), w, list(range(w))) for w in WIDTHS]
    if args.drop_groups:
        w = args.drop_groups
        for name, start in GROUPS.items():
            if start < w:
                experiments.append((f"{w}-without-{name}", w,
                                    [i for i in range(w) if not start <= i < start + 8]))
    for name, width, columns in experiments:
        # Remap splits to the original schema on export. This permits
        # serving an ablation with exactly the same Go feature extractor.
        def features(part):
            return part["x"][:, columns]

        model = HistGradientBoostingClassifier(
            max_iter=120, learning_rate=0.09, max_depth=6, max_leaf_nodes=23,
            l2_regularization=2.5, min_samples_leaf=24, max_bins=128,
            early_stopping=False, random_state=67,
        ).fit(features(train), train["label"])
        margin = model.decision_function(features(cal))
        cuts = calibrate(cal["label"], margin)
        validation = model.decision_function(features(valid))
        result = dict(cuts=cuts, validation=metrics(valid["label"], validation, cuts),
                      calibration=metrics(cal["label"], margin, cuts))
        path = args.directory / f"param-{name}.svhp"
        export(path, model, width, cuts, columns)
        result["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
        results["variants"][name] = result
        print(name, result["validation"], flush=True)
    (args.directory / "ablation.json").write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    main()
