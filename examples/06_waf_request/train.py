"""Fit and evaluate binary classifiers using only the published Parquet features."""

import argparse
import base64
import hashlib
import json
import struct
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

import numpy as np
import pyarrow.parquet as pq
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from threadpoolctl import threadpool_limits

SPLITS = ("train", "calibration", "test", "external")


def read_arrays(root, split):
    data = pq.read_table(
        root / (split + ".parquet"),
        columns=["features", "label", "source", "family", "route_seen_in_train"],
    )
    features = data["features"].combine_chunks().values.to_numpy().reshape(-1, 256)
    return (
        features,
        data["label"].to_numpy(),
        np.array(data["source"].to_pylist()),
        np.array(data["family"].to_pylist(), dtype=object),
        data["route_seen_in_train"].to_numpy(),
    )


def fast_features(x, data):
    v = np.zeros((len(x), 80), dtype=np.float32)
    v[:, :64] = x[:, 192:256]
    methods = {"GET": 64, "POST": 65, "PUT": 66, "PATCH": 67, "DELETE": 68}
    for i, (method, media) in enumerate(
        zip(data["method"].to_pylist(), data["content_type"].to_pylist())
    ):
        v[i, methods.get(method, 69)] = 1
        code = 75
        if not media:
            code = 70
        elif media == "application/json" or media.endswith("+json"):
            code = 71
        elif media == "application/x-www-form-urlencoded":
            code = 72
        elif media.startswith("multipart/"):
            code = 73
        elif media.startswith("text/"):
            code = 74
        v[i, code] = 1
    v[:, 76] = np.minimum(data["target_bytes"].to_numpy(), 65536) / 65536
    v[:, 77] = np.minimum(data["body_bytes"].to_numpy(), 1 << 20) / (1 << 20)
    count = data["query_count"].to_numpy()
    v[:, 78] = np.minimum(count, 255) / 256
    v[:, 79] = count > 0
    return v


def read_fast_arrays(root, split, previous, return_mask=False):
    x, y, s, f, r = read_arrays(root, split)
    data = pq.read_table(
        root / (split + ".parquet"),
        columns=["method", "content_type", "target_bytes", "body_bytes", "query_count"],
    )
    v = fast_features(x, data)
    keys = [hashlib.sha256(row).digest()[:16] for row in v.astype("<f4", copy=False)]
    mask = np.array([k not in previous for k in keys])
    previous.update(keys)
    result = v[mask], y[mask], s[mask], f[mask], r[mask]
    return (*result, mask) if return_mask else result


def operating_point(benign_scores, target):
    if len(benign_scores) == 0 or not 0 <= target < 1:
        raise ValueError("a benign calibration set and an FPR in [0,1) are required")
    k = int(len(benign_scores) * target)
    limit = float(np.partition(benign_scores, -k - 1)[-k - 1])
    # Exclude all ties at the budget boundary, including roundoff between
    # a BLAS dot product and the sequential float64 accumulation in Go.
    return limit + max(1e-10, abs(limit) * 1e-12)


def metrics(y, z, threshold):
    y = y.astype(bool)
    pred = z >= threshold
    n, p = len(y), int(y.sum())
    tp, fp = int(np.count_nonzero(pred & y)), int(np.count_nonzero(pred & ~y))
    return {
        "rows": n,
        "positive": p,
        "benign": n - p,
        "tp": tp,
        "fp": fp,
        "fn": p - tp,
        "tn": n - p - fp,
        "recall": (tp / p if p else None),
        "fpr": (fp / (n - p) if n > p else None),
        "precision": (tp / (tp + fp) if tp + fp else None),
        "roc_auc": (float(roc_auc_score(y, z)) if 0 < p < n else None),
        "average_precision": (
            float(average_precision_score(y, z)) if 0 < p < n else None
        ),
    }


def describe(y, z, src, family, seen, threshold):
    out = {"overall": metrics(y, z, threshold), "by_source": {}, "by_attack_family": {}}
    for s in np.unique(src):
        m = src == s
        out["by_source"][s] = metrics(y[m], z[m], threshold)
    for name in sorted({x for x in family if x is not None}):
        m = (family == name) & (y == 1)
        if m.any():
            out["by_attack_family"][name] = {
                "support": int(m.sum()),
                "detected": int((z[m] >= threshold).sum()),
            }
    if np.any(~seen):
        out["unseen_route"] = metrics(y[~seen], z[~seen], threshold)
    return out


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, allow_nan=False) + "\n")


def write_native(path, x, y, dim):
    dtype = np.dtype([("label", "u1"), ("v", "<f4", (dim,))])
    with path.open("wb") as f:
        f.write(b"WAFVEC01" + struct.pack("<I", dim))
        for i in range(0, len(y), 8192):
            n = min(8192, len(y) - i)
            b = np.empty(n, dtype=dtype)
            b["label"] = y[i : i + n]
            b["v"] = x[i : i + n, :dim]
            f.write(b.tobytes())


def linear(args):
    root = args.dataset
    out = args.out
    out.mkdir(exist_ok=True, parents=True)
    x, y, _, _, _ = read_arrays(root, "train")
    cal, cy, cs, cf, cr = read_arrays(root, "calibration")
    reports = {}
    models = {}
    with threadpool_limits(limits=4):
        for dim in (64, 128, 256):
            xx = np.ascontiguousarray(x[:, :dim], dtype=np.float32)
            mean = xx.mean(axis=0, dtype=np.float64)
            std = xx.std(axis=0, dtype=np.float64)
            std[std < 1e-4] = 1.0
            # fit() does not mutate the published feature matrix.
            fit_x = ((xx - mean) / std).astype(np.float32)
            model = LogisticRegression(
                C=1.0, max_iter=2000, tol=1e-5, solver="lbfgs"
            ).fit(fit_x, y)
            del fit_x
            w = model.coef_[0].astype(np.float64) / std
            b = float(model.intercept_[0] - w @ mean)
            z = cal[:, :dim].astype(np.float64) @ w + b
            threshold = operating_point(z[cy == 0], args.fpr)
            weight_doc = {
                "format": "secvec-waf-linear-v1",
                "dimension": dim,
                "weights": w.tolist(),
                "intercept": b,
                "logit_threshold": threshold,
                "calibration_target_fpr": args.fpr,
            }
            write_json(out / f"linear-{dim}d.json", weight_doc)
            models[dim] = (w, b, threshold)
            reports[dim] = {
                "iterations": int(model.n_iter_[0]),
                "calibration": describe(cy, z, cs, cf, cr, threshold),
            }
        best = max(v["calibration"]["overall"]["recall"] for v in reports.values())
        # Select on calibration before opening the test and external partitions.
        dim = min(
            d
            for d, v in reports.items()
            if v["calibration"]["overall"]["recall"] >= best - 0.005
        )
        write_json(
            out / "selected-linear.json",
            {
                "model": f"linear-{dim}d.json",
                "dimension": dim,
                "rule": "smallest prefix within 0.005 absolute recall of best linear head at the calibration FPR budget",
            },
        )
        for split in ("test", "external"):
            sx, sy, ss, sf, sr = read_arrays(root, split)
            for d, (w, b, threshold) in models.items():
                z = sx[:, :d].astype(np.float64) @ w + b
                reports[d][split] = describe(sy, z, ss, sf, sr, threshold)
    write_json(out / "linear-evaluation.json", reports)
    print(
        "selected",
        dim,
        "calibration",
        reports[dim]["calibration"]["overall"],
        "test",
        reports[dim]["test"]["overall"],
        flush=True,
    )


def export_tree(nodes):
    # Store a complete depth-three tree so every score takes three comparisons.
    # If fitting ended a branch early, both halves carry that leaf's value.
    features = [0] * 7
    thresholds = [0.0] * 7
    leaves = [0.0] * 8

    def visit(index, slot):
        node = nodes[index]
        if slot >= 7:
            if not node["is_leaf"]:
                raise ValueError("boosted tree exceeds serving depth")
            leaves[slot - 7] = float(node["value"])
        elif node["is_leaf"]:
            visit(index, 2 * slot + 1)
            visit(index, 2 * slot + 2)
        else:
            features[slot] = int(node["feature_idx"])
            thresholds[slot] = float(node["num_threshold"])
            visit(int(node["left"]), 2 * slot + 1)
            visit(int(node["right"]), 2 * slot + 2)

    visit(0, 0)
    return {"features": features, "thresholds": thresholds, "leaves": leaves}


def boosted(args):
    fast = args.action == "fast"
    dim = 80 if fast else 128
    name = "fast" if fast else "boosted"
    seen = set()

    def arrays(split):
        if fast:
            return read_fast_arrays(args.dataset, split, seen)
        return read_arrays(args.dataset, split)

    out = args.out
    out.mkdir(exist_ok=True, parents=True)
    x, y, _, _, _ = arrays("train")
    with threadpool_limits(limits=4):
        m = HistGradientBoostingClassifier(
            max_iter=192 if fast else 96,
            learning_rate=0.12,
            max_depth=3,
            max_leaf_nodes=8,
            min_samples_leaf=32,
            l2_regularization=1.0,
            early_stopping=False,
            random_state=20261207,
        )
        m.fit(x[:, :dim], y)
        trees = [export_tree(stage[0].nodes) for stage in m._predictors]
        intercept = float(m._baseline_prediction[0, 0])
        report = {}
        for split in SPLITS[1:]:
            sx, sy, ss, sf, sr = arrays(split)
            v = sx[:, :dim]
            z = m.decision_function(v)
            if split == "calibration":
                threshold = operating_point(z[sy == 0], args.fpr)
                # Check that the portable serving format preserves sklearn decisions.
                got = np.full(len(v), intercept)
                axis = np.arange(len(v))
                for tree in trees:
                    slot = np.zeros(len(v), dtype=int)
                    for _ in range(3):
                        go_right = (
                            v[axis, np.asarray(tree["features"])[slot]].astype(
                                np.float64
                            )
                            > np.asarray(tree["thresholds"])[slot]
                        )
                        slot = 2 * slot + 1 + go_right
                    got += np.asarray(tree["leaves"])[slot - 7]
                np.testing.assert_allclose(got, z, rtol=0, atol=1e-10)
                write_json(
                    out / f"{name}-{dim}d.json",
                    {
                        "format": "secvec-waf-boosted-v1",
                        "feature_view": "waf-fast-v1" if fast else "waf_request_v1",
                        "dimension": dim,
                        "intercept": intercept,
                        "logit_threshold": threshold,
                        "trees": trees,
                        "calibration_target_fpr": args.fpr,
                    },
                )
            report[split] = describe(sy, z, ss, sf, sr, threshold)
    write_json(out / f"{name}-evaluation.json", report)
    print("boosted calibration", report["calibration"]["overall"], flush=True)


def write_native_profile(model, threshold, out):
    write_json(
        out / "native-128d.json",
        {
            "format": "secvec-waf-native-v1",
            "dimension": 128,
            "svmodel": base64.b64encode(model.read_bytes()).decode("ascii"),
            "attack_probability_threshold": threshold,
        },
    )


def native(args):
    root = args.dataset
    out = args.out
    out.mkdir(exist_ok=True, parents=True)
    with TemporaryDirectory(dir=args.scratch) as tmp:
        tmp = Path(tmp)
        for split in SPLITS:
            x, y, _, _, _ = read_arrays(root, split)
            write_native(tmp / (split + ".bin"), x, y, 128)
            del x, y
        model = out / "waf-request-128.svmodel"
        subprocess.run(
            [
                str(args.encoder),
                "train",
                "-train",
                str(tmp / "train.bin"),
                "-calibration",
                str(tmp / "calibration.bin"),
                "-epochs",
                str(args.epochs),
                "-out",
                str(model),
            ],
            check=True,
        )
        report = {}
        for split in SPLITS[1:]:
            data = pq.read_table(
                root / (split + ".parquet"),
                columns=["label", "source", "family", "route_seen_in_train"],
            )
            y = data["label"].to_numpy()
            s = np.array(data["source"].to_pylist())
            family = np.array(data["family"].to_pylist(), dtype=object)
            seen = data["route_seen_in_train"].to_numpy()
            raw = subprocess.check_output(
                [
                    str(args.encoder),
                    "evaluate",
                    "-model",
                    str(model),
                    "-input",
                    str(tmp / (split + ".bin")),
                ]
            )
            scores = np.frombuffer(raw, dtype=[("p", "<f4"), ("decision", "u1")])
            if len(scores) != len(y):
                raise ValueError("native predictions do not match input size")
            z = scores["p"].astype(np.float64)
            if split == "calibration":
                threshold = operating_point(z[y == 0], args.fpr)
            report[split] = describe(y, z, s, family, seen, threshold)
            report[split]["native_default_decision"] = metrics(
                y, scores["decision"], 0.5
            )
        report["attack_probability_threshold"] = threshold
        write_native_profile(model, threshold, out)
        write_json(out / "native-evaluation.json", report)
        print("native test", report["test"]["overall"], flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=("linear", "native", "boosted", "fast"))
    p.add_argument("--dataset", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--encoder", type=Path)
    p.add_argument("--epochs", type=int, default=6)
    p.add_argument("--scratch", type=Path)
    p.add_argument("--fpr", type=float, default=0.001)
    a = p.parse_args()
    if a.action == "native" and a.encoder is None:
        p.error("--encoder is required for native training")
    if a.encoder:
        a.encoder = a.encoder.resolve()
    if a.action == "linear":
        linear(a)
    elif a.action in ("boosted", "fast"):
        boosted(a)
    else:
        native(a)
