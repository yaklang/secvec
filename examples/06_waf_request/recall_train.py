"""Fit the v3 WAF recall stages from numerical request views and labelled fragments."""

import argparse
import base64
import json
from collections import defaultdict
from pathlib import Path

import numpy as np
import pyarrow.parquet as pq
from quality_data import order_digest
from quality_train import vectors
from recall_data import check_digest
from scipy import sparse
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import SGDClassifier
from threadpoolctl import threadpool_limits
from train import export_tree

MARKUP = (18, 20, 19, 22, 24, 25, 31, 32, 33, 34, 38, 39)
LAYOUT = (1, 2, 3, 4, 5, 6, 7, 9, 10, 13, 14, 18, 21, 23, 25, 26, 27, 29)
SEED = 20261210


class Rows:
    def __init__(self, path, name):
        tab = pq.read_table(path / f"{name}.parquet")
        self.y = tab["label"].to_numpy()
        self.src = np.array(tab["source"].to_pylist())
        self.family = np.array(tab["family"].to_pylist(), dtype=object)
        self.split = np.array(tab["split"].to_pylist())
        self.group = tab["route_group"].to_pylist()
        self.shape = vectors(tab, "shape", 80)
        self.terms = (
            sparse.load_npz(path / f"{name}-terms.npz")
            if name != "calibration"
            else None
        )
        if self.terms is not None and self.terms.shape != (len(tab), 32768):
            raise ValueError("term matrix shape differs from the observation table")
        self.fit = self.split == "train"
        if name != "fragments":
            self.native = tab["native"].to_numpy()
            self.old = tab["previous"].to_numpy()
            self.content = vectors(tab, "content", 40)
            self.tail = vectors(tab, "fast_tail", 4)


def source_weights(y, src, normal, anomalous, lower, upper):
    weights = np.ones(len(y))
    for source in np.unique(src):
        for label, target in enumerate((normal, anomalous)):
            take = (src == source) & (y == label)
            if take.any():
                weights[take] = np.clip(target / take.sum(), lower, upper)
    return weights


def fit_text(blocks, native_floor):
    matrices = []
    labels = []
    sources = []
    families = []
    hard = []
    folds = []
    for rows in blocks:
        take = rows.fit
        matrices.append(rows.terms[take])
        labels.append(rows.y[take])
        sources.append(rows.src[take])
        families.append(rows.family[take])
        missed = (
            (rows.native >= native_floor) & ~rows.old
            if hasattr(rows, "native")
            else np.zeros(len(take), bool)
        )
        hard.append(missed[take])
        folds.append(
            np.asarray([int.from_bytes(k[:3], "big") % 3 for k in rows.group])[take]
        )
    matrix = sparse.vstack(matrices).tocsr()
    y, src, family, hard, fold = map(
        np.concatenate, (labels, sources, families, hard, folds)
    )
    size = np.asarray(matrix.sum(axis=1)).ravel()
    norm = (1 / np.sqrt(np.maximum(1, size))).astype(np.float32)
    idf = np.clip(
        np.log((1 + len(y)) / (1 + np.bincount(matrix.indices, minlength=32768))) + 0.5,
        1,
        4,
    ).astype(np.float32)
    features = (
        matrix.astype(np.float32).multiply(norm[:, None]).tocsr().multiply(idf).tocsr()
    )
    heads = {}
    foldscores = []
    for name in ("general", "xss"):
        take = (y == 0) | (family == "xss") if name == "xss" else np.ones(len(y), bool)
        normal, attack = (6000, 4000) if name == "xss" else (15000, 7000)
        w = source_weights(y[take], src[take], normal, attack, 0.2, 18).astype(
            np.float32
        )
        if name == "general":
            w[hard[take] & (y[take] == 1)] *= 3
        w /= w.mean()
        clf = SGDClassifier(
            loss="log_loss",
            penalty="l2",
            alpha=1e-5 if name == "general" else 2e-5,
            max_iter=30,
            tol=None,
            average=True,
            random_state=SEED,
        )
        clf.fit(features[take], y[take], sample_weight=w)
        coef = (clf.coef_.ravel() * idf).astype(float)
        scale = max(abs(coef)) / 24000
        packed = np.rint(coef / scale).astype("<i2")
        heads[name] = {
            "weights": base64.b64encode(packed.tobytes()).decode("ascii"),
            "scale": scale,
            "bias": float(clf.intercept_[0]),
        }
        # Hold out complete route or fragment-template groups for the evidence head.
        oof = np.empty(len(y))
        for k in range(3):
            train = take & (fold != k)
            fitted = SGDClassifier(**clf.get_params()).fit(
                features[train], y[train], sample_weight=w[fold[take] != k]
            )
            oof[fold == k] = fitted.decision_function(features[fold == k])
        foldscores.append(oof)
    return heads, np.column_stack(foldscores)


def evidence_head(requests, oof, native_floor):
    features = []
    labels = []
    sources = []
    importance = []
    start = 0
    for r in requests:
        take = r.fit
        n = int(take.sum())
        c = r.content[take]
        features.append(
            np.column_stack(
                (
                    r.shape[take],
                    c[:, 14:16],
                    c[:, 25:40],
                    oof[start : start + n],
                    r.tail[take],
                )
            ).astype(np.float32)
        )
        start += n
        y, s, p, old = r.y[take], r.src[take], r.native[take], r.old[take]
        w = np.ones(n)
        w[(y == 0) & (p >= 0.65)] *= 6
        w[(y == 0) & (p >= 0.82)] *= 5
        w[(y == 1) & (p >= native_floor) & ~old] *= 5
        labels.append(y)
        sources.append(s)
        importance.append(w)
    X = np.concatenate(features)
    y = np.concatenate(labels)
    weights = np.concatenate(importance) * source_weights(
        y, np.concatenate(sources), 14000, 6500, 0.1, 28
    )
    clf = HistGradientBoostingClassifier(
        max_iter=192,
        max_depth=3,
        max_leaf_nodes=8,
        learning_rate=0.12,
        min_samples_leaf=16,
        l2_regularization=2.0,
        early_stopping=False,
        random_state=SEED,
    )
    clf.fit(X, y, sample_weight=weights / weights.mean())
    return {
        "dimension": X.shape[1],
        "intercept": float(clf._baseline_prediction[0, 0]),
        "trees": [export_tree(stage[0].nodes) for stage in clf._predictors],
    }


def presence(field, indices):
    return np.sum(
        (field[:, indices] > 0) * (2 ** np.arange(len(indices))), axis=1
    ).astype(np.int32)


def layout_key(field):
    key = presence(field, LAYOUT)
    for bit, idx, threshold in [(18, 0, 0.35), (19, 11, 0.05), (20, 12, 0.125)]:
        key |= (field[:, idx] > threshold).astype(np.int32) << bit
    valid = (field[:, [1, 2, 3, 7, 9, 10]] > 0).any(1)
    return np.where(valid, key, 0)


def field_tables(blocks):
    observed = np.zeros((3, 4096, 2), dtype=int)
    fragment = np.zeros((4096, 2), dtype=int)
    # Per layout, retain only the route diversity needed for the support floor.
    layouts = defaultdict(lambda: [set(), 0, 0, 0, 0])
    for name, r in blocks.items():
        snippet = name == "fragments"
        train = r.split == "train"
        calibration = r.split == "calibration"
        for side in [1] if snippet else [0, 1]:
            field = r.shape[:, side * 40 : side * 40 + 40]
            other = r.shape[:, (1 - side) * 40 : (1 - side) * 40 + 40]
            key = presence(field, MARKUP)
            use = (
                train
                & (field[:, 18] > 0)
                & ((r.y == 0) | (r.family == "xss") | (other[:, 18] == 0))
            )
            if snippet:
                np.add.at(fragment, (key[use], r.y[use]), 1)
            else:
                ctx = (
                    (field[:, 13] > 0).astype(int)
                    if side == 0
                    else np.full(len(train), 2)
                )
                np.add.at(observed, (ctx[use], key[use], r.y[use]), 1)
            layout = layout_key(field)
            select = (train | calibration) & (layout > 0)
            if snippet:
                select &= r.y == 0
            for i in np.flatnonzero(select):
                entry = layouts[side, layout[i]]
                if train[i] and r.y[i] and len(entry[0]) < 4:
                    entry[0].add(r.group[i])
                entry[1 + 2 * int(calibration[i]) + int(r.y[i])] += 1
    keys = np.arange(4096)
    bits = {coord: (keys & (1 << i)) != 0 for i, coord in enumerate(MARKUP)}
    ratio = (fragment[:, 1] + 1) / (fragment[:, 0] + 1)
    markup = []
    for ctx in range(3):
        neg, pos = observed[ctx].T
        supported = (
            bits[18]
            & bits[20]
            & bits[25]
            & ((pos + 1) / (neg + 1) >= 4)
            & (pos >= 5)
            & (ratio >= 4)
            & (fragment[:, 1] >= 4)
        )
        # Path-only prior for a broken quoted markup boundary. A normal HTTP
        # counterexample at this exact layout disqualifies the prior.
        path = (
            (ctx == 0)
            & bits[18]
            & (bits[32] | bits[33])
            & ~bits[22]
            & (bits[31] | bits[38] | bits[25])
            & (neg == 0)
            & (ratio >= 0.2)
        )
        markup.append(keys[supported | path].tolist())
    accepted = [[], []]
    for (side, key), (groups, normal, positive, cal_normal, cal_positive) in sorted(
        layouts.items()
    ):
        if (
            len(groups) >= 4
            and positive >= 64
            and cal_positive >= 3
            and normal == 0
            and cal_normal == 0
        ):
            accepted[side].append(int(key))
    return markup, accepted


def train(args):
    manifest = json.loads((args.delta / "manifest.json").read_text())
    check_digest(args.profile, manifest["base_profile_sha256"])
    for name, digest in manifest["sha256"].items():
        check_digest(args.delta / name, digest)
    for part, digest in manifest["historical_order_sha256"].items():
        ids = pq.read_table(args.views / f"{part}.parquet", columns=["request_id"])
        if order_digest(ids["request_id"]) != digest:
            raise ValueError(f"{part} belongs to a different base dataset")
    old = json.loads(args.profile.read_text())
    blocks = {
        name: Rows(args.views if name in ("train", "calibration") else args.delta, name)
        for name in ("train", "http", "fragments", "calibration")
    }
    blocks["train"].fit &= np.load(
        args.delta / "train-eligible.npy", allow_pickle=False
    )
    original = json.loads(args.original.read_text())
    check_digest(args.original, manifest["original_profile_sha256"])
    floor = original["confirm"]["attack_probability_threshold"]
    with threadpool_limits(limits=2):
        heads, oof = fit_text(
            [blocks[k] for k in ("train", "http", "fragments")], floor
        )
    with threadpool_limits(limits=4):
        evidence = evidence_head([blocks["train"], blocks["http"]], oof, floor)
    markup, layouts = field_tables(blocks)
    old["format"] = "secvec-waf-cascade-v3"
    old["recall"] = dict(
        **heads,
        evidence=evidence,
        markup_keys=markup,
        layout_keys=layouts,
        layout_margins=[4.0, 3.0],
        rescue_margins=[1.0, 1.0],
        native_floor=floor,
    )
    args.out.write_text(json.dumps(old, separators=(",", ":"), allow_nan=False) + "\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for k in ("views", "delta", "out"):
        p.add_argument("--" + k, type=Path, required=True)
    p.add_argument(
        "--profile",
        type=Path,
        default=Path(__file__).with_name("waf-cascade-low-fp.json"),
    )
    p.add_argument(
        "--original", type=Path, default=Path(__file__).with_name("waf-cascade.json")
    )
    train(p.parse_args())
