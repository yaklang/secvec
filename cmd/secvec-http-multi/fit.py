"""Train the HTTP region ranker or the pooled request classifier.

    python3 cmd/secvec-http-multi/fit.py rank fields.bin output
    python3 cmd/secvec-http-multi/fit.py request requests.bin output --ablate

The ranker consumes explicitly labelled rows from secvec-http-param.
The request classifier consumes a different row type from secvec-http-multi.
Splits 0/1/2 are fit, operating point calibration and held-out evaluation.
"""
from pathlib import Path
import argparse
import hashlib
import json
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "secvec-http-param"))
from train import ROW, calibrate, export, metrics, np, sklearn, HistGradientBoostingClassifier

REQUEST_WIDTH = 248
REQUEST = np.dtype([("split", "u1"), ("label", "u1"), ("reserved", "<u2"),
                    ("x", "<f4", REQUEST_WIDTH)])


def fit(parts, kind, name, columns, directory):
    rank = kind == "rank"
    compact = name == "compact"
    width, magic = (88, b"SVHRNK01") if rank else (REQUEST_WIDTH, b"SVHREQ01")
    train, cal, valid = parts
    model = HistGradientBoostingClassifier(
        max_iter=24 if rank else (72 if compact else 128),
        learning_rate=.19 if rank else (.14 if compact else .09),
        max_depth=3 if rank else (4 if compact else 5),
        max_leaf_nodes=8 if rank else (14 if compact else 18),
        l2_regularization=4, min_samples_leaf=36, max_bins=128, early_stopping=False,
        random_state=69,
    ).fit(train["x"][:, columns], train["label"])
    margin = model.decision_function(cal["x"][:, columns])
    cuts = calibrate(cal["label"], margin)
    scores = model.decision_function(valid["x"][:, columns])
    path = directory / (name + ".svhf")
    export(path, model, width, cuts, columns, magic)
    # Inspect which blocks actually receive splits, including window features.
    usage = [0] * width
    for (tree,) in model._predictors:
        for node in tree.nodes:
            if not node["is_leaf"]:
                usage[columns[node["feature_idx"]]] += 1
    res = dict(cuts=cuts, splits=usage, sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
               validation_margins_sha256=hashlib.sha256(scores.astype("<f8").tobytes()).hexdigest(),
               calibration=metrics(cal["label"], margin, cuts),
               validation=metrics(valid["label"], scores, cuts))
    print(name, res["validation"], flush=True)
    return res


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("kind", choices=["rank", "request"])
    p.add_argument("rows", type=Path)
    p.add_argument("directory", type=Path)
    p.add_argument("--ablate", action="store_true")
    p.add_argument("--compact", action="store_true", help="fit only the smaller request model")
    args = p.parse_args()
    rank = args.kind == "rank"
    dtype = ROW if rank else REQUEST
    if args.rows.stat().st_size % dtype.itemsize:
        p.error("truncated input")
    rows = np.fromfile(args.rows, dtype=dtype)
    if (np.any(rows["split"] > 2) or np.any(rows["label"] > 1)
            or np.any(rows["reserved"]) or not np.isfinite(rows["x"]).all()):
        p.error("invalid examples")
    parts = [rows[rows["split"] == i] for i in range(3)]
    counts = [np.bincount(d["label"], minlength=2).tolist() for d in parts]
    if min(map(min, counts)) == 0 or counts[1][0] < 1000 or counts[1][1] < 200:
        p.error("missing split, class or insufficient calibration samples")
    args.directory.mkdir(parents=True, exist_ok=True)
    variants = {args.kind: list(range(88 if rank else REQUEST_WIDTH))}
    if args.compact:
        if rank or args.ablate:
            p.error("--compact requires request without --ablate")
        variants = {"compact": list(range(REQUEST_WIDTH))}
    if not rank and args.ablate:
        variants.update(
            global_only=list(range(128)),
            local_only=list(range(128, REQUEST_WIDTH)),
            no_windows=[i for i in range(REQUEST_WIDTH) if not (40 <= i < 48 or 176 <= i < 184)],
        )
    report = dict(numpy=np.__version__, sklearn=sklearn.__version__, counts=counts,
                  variants={k: fit(parts, args.kind, k, cols, args.directory)
                            for k, cols in variants.items()})
    (args.directory / (args.kind + ".json")).write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
