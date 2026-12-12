"""Fit or ablate a content classifier. Requires the private split receipts.

Run the exporter for each source/split as described in dataset.py, then
  python3 fit.py --training /private/training --matrices /private/matrices \
      --sources v1 v2 v3 v4 v5 content-v1 content-v2 --variant compact-bx \
      --exclude /private/training/fit_exclusions_v3.jsonl --verify-v2 --out /private/content_v2.svc

Use --variant normalized-bx with the same v2 inputs and exclusions for
the supplementary normalized-view classifier. It learns the same content
labels from byte ratios, symbol presence and lexical observations shared
by the two tracks. No derived HTTP requests enter this fit.

Use --trees 36 --variant legacy text complexity syntax 32 48 64 96
or --variant 96 no-text no-complexity no-syntax no-lexical for diagnostics.
Every classifier fits independent source labels. Request and risk labels
are only checked for alignment. Scores are corpus-relative and must not
be interpreted as probabilities of safety.
"""

import argparse
import hashlib
import json
import os
import struct
from pathlib import Path

os.environ["OMP_NUM_THREADS"] = "1"
os.environ["OPENBLAS_NUM_THREADS"] = "1"
os.environ["VECLIB_MAXIMUM_THREADS"] = "1"

import numpy as np
import sklearn
from dataset import partitions
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from sklearn.preprocessing import StandardScaler

CLASSES = [
    "natural",
    "short_text",
    "document",
    "markdown",
    "source",
    "javascript",
    "sql",
    "template",
    "html",
    "config",
    "log",
    "yaml",
    "json",
    "serialized",
    "xml",
    "minified_js",
    "graphql",
    "regex",
    "identifier",
    "url",
]
COMPACT = [
    0,
    1,
    2,
    3,
    4,
    8,
    9,
    *range(16, 25),
    26,
    29,
    30,
    *range(40, 64),
    *range(72, 92),
]
# Coordinate identities in the raw training matrix. The normalized
# decoder has byte totals and a bitset, not character or symbol counts.
NORMALIZED = [
    0,
    1,
    2,
    3,
    8,
    9,
    *range(48, 64),
    72,
    75,
    81,
    87,
    40,
    41,
    42,
    43,
    44,
    47,
    74,
    76,
    77,
    78,
    79,
    80,
    73,
    19,
]
COLUMNS = {
    "compact": COMPACT,
    "normalized": NORMALIZED,
    "text": [*range(16), *range(64, 72)],
    "complexity": list(range(16, 32)),
    "syntax": list(range(32, 64)),
    "lexical": list(range(48, 64)),
}
for name, columns in list(COLUMNS.items()):
    COLUMNS["no-" + name] = [i for i in range(96) if i not in columns]
for width in (32, 48, 64, 80, 96):
    COLUMNS[str(width)] = list(range(width))


def normalized_features(v):
    out = v[:, NORMALIZED].copy()
    # ASCII counts per scalar become counts per byte. In an all-Unicode
    # string these four ASCII counts are already zero. Invalid UTF-8
    # already uses bytes as the denominator.
    scale = np.ones(len(v), dtype="f")
    use = (v[:, 1] != 0) & (v[:, 4] < 1)
    scale[use] = (1 - v[use, 81]) / (1 - v[use, 4])
    out[:, 2:6] *= scale[:, None]
    out[:, 26:38] = out[:, 26:38] != 0
    return out


def features(data, variant):
    x, v, y, projects = data
    if variant == "legacy":
        return x[:, :88], y, projects
    if variant == "morphology":
        return x[:, [*range(24), *range(76, 82)]], y, projects
    name, _, extra = variant.partition("-")
    if variant in COLUMNS:
        name, extra = variant, ""
    if name not in COLUMNS or extra not in {"", "b", "x", "bx"}:
        raise ValueError("unsupported variant")
    base = normalized_features(v) if name == "normalized" else v[:, COLUMNS[name]]
    transforms = [base]
    if "x" in extra:
        magnitude = np.abs(base)
        transforms.append(magnitude / (magnitude + np.float32(0.025)))
    if "b" in extra:
        transforms.append((base != 0).astype("f"))
    return np.ascontiguousarray(np.column_stack(transforms)), y, projects


def evaluate(y, score, projects):
    valid = y >= 0
    target = y[valid]
    output = score[valid]
    summary = {
        "usable": len(target),
        "positives": int(target.sum()),
        "projects": len(np.unique(projects[valid])),
        "positive_projects": len(np.unique(projects[y == 1])),
    }
    if len(target) > target.sum() > 0:
        summary["ap"] = float(average_precision_score(target, output))
        summary["auc"] = float(roc_auc_score(target, output))
        summary["logloss"] = float((np.logaddexp(0, output) - target * output).mean())
    return summary


def fit(data, variant, trees):
    (x, y, _), cal, val = [
        features(data[name], variant) for name in ("train", "calibration", "validation")
    ]
    width = x.shape[1]
    weights = np.zeros((width + 1, len(CLASSES)), dtype="<f4")
    result = {"inputs": width, "classes": {}}
    mask = 0
    for j, label in enumerate(CLASSES):
        use = y[:, j] >= 0
        target = y[use, j]
        if target.sum() < 16 or (1 - target).sum() < 16:
            continue
        mask |= 1 << j
        tr = x[use]
        if trees:
            m = HistGradientBoostingClassifier(
                max_iter=trees,
                max_bins=63,
                max_leaf_nodes=8,
                max_depth=3,
                early_stopping=False,
                min_samples_leaf=24,
                l2_regularization=0.5,
                learning_rate=0.16,
                random_state=731,
            )
            m.fit(tr, target)
        else:
            scaler = StandardScaler().fit(tr)
            m = LogisticRegression(C=0.2, max_iter=300).fit(
                scaler.transform(tr), target
            )
            if m.n_iter_.max() >= m.max_iter:
                raise ValueError("nonconverged class " + label)
            w = m.coef_[0] / scaler.scale_
            weights[1:, j] = w
            weights[0, j] = m.intercept_[0] - scaler.mean_ @ w
        row = result["classes"][label] = {
            "training_examples": len(target),
            "training_positives": int(target.sum()),
        }
        for split, (features_, truth, projects) in (
            ("calibration", cal),
            ("validation", val),
        ):
            if trees:
                score = m.decision_function(features_)
            else:
                score = features_.astype("d") @ weights[1:, j] + float(weights[0, j])
            row[split] = evaluate(truth[:, j], score, projects)
    for split in ("calibration", "validation"):
        scores = [
            r[split]["ap"] for r in result["classes"].values() if "ap" in r[split]
        ]
        result[split] = {
            "labels": len(scores),
            "macro_ap": float(np.mean(scores)) if scores else None,
        }
    if trees or variant not in ("compact-bx", "normalized-bx"):
        return result, None
    if not mask or not np.isfinite(weights).all():
        raise ValueError("invalid coefficients")
    # Per-coordinate triples let a serving worker skip zeros in all heads.
    magic, columns = (
        (b"SVCNM001", NORMALIZED)
        if variant == "normalized-bx"
        else (b"SVCNT001", COMPACT)
    )
    header = struct.pack("<8sHHI", magic, len(columns), len(CLASSES), mask)
    payload = (
        header
        + bytes(columns)
        + weights[0].tobytes()
        + weights[1:].reshape(3, -1, len(CLASSES)).transpose(1, 0, 2).tobytes()
    )
    encoded = payload + hashlib.sha256(payload).digest()
    result["sha256"] = hashlib.sha256(encoded).hexdigest()
    return result, encoded


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--training", type=Path, required=True)
    p.add_argument("--matrices", type=Path, required=True)
    p.add_argument("--sources", nargs="+", required=True)
    p.add_argument("--variant", nargs="+", default=["compact-bx"])
    p.add_argument("--trees", type=int, default=0)
    p.add_argument("--exclude", type=Path, help="training exclusion receipt (JSONL)")
    p.add_argument("--out", type=Path)
    verify = p.add_mutually_exclusive_group()
    for version in ("v1", "v2"):
        verify.add_argument(
            "--verify-" + version,
            dest="verify",
            action="store_const",
            const=version,
            help="require the released inputs, environment and model for " + version,
        )
    args = p.parse_args()
    if (args.out or args.verify) and (
        args.variant not in (["compact-bx"], ["normalized-bx"]) or args.trees
    ):
        p.error("only compact-bx and normalized-bx linear models support export")
    if args.verify == "v1" and args.variant == ["normalized-bx"]:
        p.error("normalized-bx requires the v2 inputs")
    data, receipt = partitions(
        args.training, args.matrices, args.sources, CLASSES, args.exclude
    )
    out = {
        "version": 1,
        "numpy": np.__version__,
        "sklearn": sklearn.__version__,
        "partitions": receipt,
        "trees": args.trees,
        "exclusions_sha256": hashlib.sha256(args.exclude.read_bytes()).hexdigest()
        if args.exclude
        else None,
        "results": {},
    }
    for variant in args.variant:
        out["results"][variant], encoded = fit(data, variant, args.trees)
        if args.verify:
            expected = json.loads(
                Path(__file__).with_name(args.verify + ".json").read_bytes()
            )
            fields = ("partitions", "numpy", "sklearn", "exclusions_sha256")
            key = (
                "normalized_model_sha256"
                if variant == "normalized-bx"
                else "model_sha256"
            )
            if (
                any(expected[key] != out[key] for key in fields)
                or expected["classes"] != CLASSES
                or expected["sources"] != args.sources
                or expected[key] != out["results"][variant]["sha256"]
            ):
                p.error(
                    "inputs, labels, environment or model differ from content "
                    + args.verify
                )
        if args.out:
            with args.out.open("xb") as file:
                file.write(encoded)
    print(json.dumps(out, allow_nan=False, sort_keys=True))


if __name__ == "__main__":
    main()
