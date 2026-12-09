"""Fit or evaluate the content-aware WAF profile on frozen numerical feature views."""

import argparse
import base64
import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

import numpy as np
import pyarrow.parquet as pq
from cascade import tree_logits
from quality_data import order_digest, signatures
from sklearn.ensemble import HistGradientBoostingClassifier
from threadpoolctl import threadpool_limits
from train import SPLITS, export_tree, fast_features, write_json, write_native

BASE = {"micro", "waf_v2", "openappsec"}
AUX_SPLITS = ("supplement_test", "challenge")


def vectors(tab, key, width):
    return tab[key].combine_chunks().values.to_numpy().reshape(-1, width)


def data(base, quality, split, seen):
    blocks = []
    ys = []
    sources = []
    families = []
    if split in SPLITS:
        base_rows = pq.read_table(base / (split + ".parquet"))
        side = pq.read_table(quality / (split + "-content.parquet"))
        if side.schema.metadata[
            b"secvec.request_order_sha256"
        ].decode() != order_digest(base_rows["request_id"]) or len(side) != len(
            base_rows
        ):
            raise ValueError(f"content sidecar does not match {split}")
        x = vectors(base_rows, "features", 256)
        f = fast_features(x, base_rows)
        keys = signatures(f)
        ix = np.asarray([k not in seen for k in keys])
        seen.update(keys)
        blocks.append((x[ix], f[ix], vectors(side, "content_features", 40)[ix]))
        base_rows = base_rows.filter(ix)
        ys.extend(base_rows["label"].to_pylist())
        sources.extend(base_rows["source"].to_pylist())
        families.extend(base_rows["family"].to_pylist())
    if split == "blind":
        tab = pq.read_table(quality / "blind.parquet")
    else:
        tab = pq.read_table(
            quality / "supplement.parquet", filters=[("split", "=", split)]
        )
    if len(tab):
        x = vectors(tab, "features", 256)
        blocks.append((x, fast_features(x, tab), vectors(tab, "content_features", 40)))
        ys.extend(tab["label"].to_pylist())
        sources.extend(tab["source"].to_pylist())
        families.extend(tab["family"].to_pylist())
    x, f, c = (np.concatenate(rows) for rows in zip(*blocks))
    return (
        x,
        f,
        c,
        np.asarray(ys, dtype=np.uint8),
        np.asarray(sources),
        np.asarray(families, dtype=object),
    )


def reference(base):
    old = json.loads((base / "models/cascade.json").read_text())
    if (
        old["format"] != "secvec-waf-cascade-v1"
        or base64.b64decode(old["confirm"]["svmodel"], validate=True)
        != (base / "models/waf-request-128.svmodel").read_bytes()
    ):
        raise ValueError(
            "the reference cascade and native model must match the original WAF profile"
        )
    return old


def native_scores(encoder, base, x, y):
    with TemporaryDirectory() as tmp:
        packed = Path(tmp) / "request.wvec"
        write_native(packed, x, y, 128)
        buf = subprocess.check_output(
            [
                str(encoder),
                "evaluate",
                "-model",
                str(base / "models/waf-request-128.svmodel"),
                "-input",
                str(packed),
            ]
        )
    p = np.frombuffer(buf, dtype=[("p", "<f4"), ("d", "u1")])["p"].astype(float)
    if len(p) != len(y):
        raise ValueError("incomplete native scores")
    return p


def marked_content(c):
    markup = (c[:, [16, 19, 22, 23]] > 0).any(1)
    uri = (c[:, 0] > 0) & (c[:, [2, 3, 4, 5, 6, 9]] > 0).any(1)
    return markup | uri | (c[:, 32:36] > 0).any(1)


def weights(y, src, family, hard):
    """Cap per-source/class influence and upweight family labels and prior false alarms."""
    w = np.ones(len(y), dtype=np.float64)
    for source in np.unique(src):
        for val in (0, 1):
            ix = (src == source) & (y == val)
            if not np.any(ix):
                continue
            target = (
                (50000 if val == 0 else 35000)
                if source in BASE
                else (22000 if val == 0 else 9000)
            )
            w[ix] = np.clip(target / ix.sum(), 0.30, 24)
    for fam in ("ssrf", "xss"):
        for source in np.unique(src):
            ix = (src == source) & (family == fam) & (y == 1)
            if ix.any():
                w[ix] = np.maximum(w[ix], min(24, 3500 / ix.sum()))
    w[(y == 0) & hard] *= 3
    return w


def fit_head(values, y, weight, view, family=False):
    weight = weight / weight.mean()
    clf = HistGradientBoostingClassifier(
        max_iter=128 if family else 256,
        max_depth=3,
        max_leaf_nodes=8,
        learning_rate=0.1 if family else 0.11,
        min_samples_leaf=12 if family else 30,
        l2_regularization=2.0 if family else 1.0,
        early_stopping=False,
        random_state=20261209,
    )
    with threadpool_limits(limits=4):
        clf.fit(values, y, sample_weight=weight)
    return {
        "format": "secvec-waf-boosted-v1",
        "feature_view": view,
        "dimension": 40 if family else values.shape[1],
        "trees": [export_tree(stage[0].nodes) for stage in clf._predictors],
        "intercept": float(clf._baseline_prediction[0, 0]),
        "logit_threshold": 0.0,
    }


def fit_family(c, y, src, family):
    keep = (y == 0) | np.isin(family, ["xss", "ssrf"])
    y, src, family = y[keep], src[keep], family[keep]
    w = np.ones(len(y))
    for source in np.unique(src):
        for kind in ("normal", "xss", "ssrf"):
            mask = (src == source) & (
                (y == 0) if kind == "normal" else (family == kind)
            )
            if mask.any():
                w[mask] = np.clip(
                    (30000 if kind == "normal" else 4000) / mask.sum(), 0.1, 64
                )
    return fit_head(
        np.ascontiguousarray(c[keep, :28]), y, w, "waf-content-v1", family=True
    )


def wfpr(y, s, p):
    """Enforce both pooled and equally source-weighted benign false-positive budgets."""
    n = y == 0
    return max(p[n].mean(), np.mean([p[n & (s == k)].mean() for k in np.unique(s[n])]))


def limit(z, y, s, target, already=None):
    # Scores for requests rejected by the gate remain -inf, including in the
    # denominator. Freeze cutoffs using final decisions at both benign budgets.
    if already is None:
        already = np.zeros(len(y), bool)
    if wfpr(y, s, already) > target:
        return np.inf
    nz = np.unique(z[(y == 0) & ~already & np.isfinite(z)])
    cand = np.r_[-1e9, np.nextafter(nz, np.inf), 1e9]
    lo = 0
    hi = len(cand) - 1
    while lo < hi:
        i = (lo + hi) // 2
        if wfpr(y, s, already | (z >= cand[i])) <= target:
            hi = i
        else:
            lo = i + 1
    return float(cand[lo])


def quantile_low(score, mask, loss):
    values = score[mask]
    k = int(len(values) * loss)
    if not len(values):
        raise ValueError("empty positive calibration stratum")
    return float(np.partition(values, k)[k]) - 1e-10


def calibrate(old, family, fast, boost, cal, p):
    x, f, c, y, src, fam = cal
    q = tree_logits(old["gate"], f)
    r = tree_logits(family, c)
    a = tree_logits(fast, np.hstack((f, c)))
    w = tree_logits(boost, np.hstack((x[:, :128], c)))
    ref = (y == 1) & (p >= old["confirm"]["attack_probability_threshold"])
    gate = quantile_low(q, ref, 0.02)
    marked = marked_content(c)
    opened = q >= gate
    family["logit_threshold"] = limit(r, y, src, 0.0004)
    high = r >= family["logit_threshold"]
    eligible = opened & ~high
    # Require independent content evidence to use the lower native cutoff.
    # Freeze these cutoffs before the auxiliary heads and the fast reject gate.
    ordinary = limit(np.where(eligible & ~marked, p, -np.inf), y, src, 0)
    detected = high | (eligible & ~marked & (p >= ordinary))
    threshold = limit(np.where(eligible & marked, p, -np.inf), y, src, 0.001, detected)
    fast["logit_threshold"] = limit(a, y, src, 0.0004)
    boost["logit_threshold"] = limit(w, y, src, 0.0004)
    direct = opened & (high | (a >= fast["logit_threshold"]))
    pos = (p >= np.where(marked, threshold, ordinary)) | (w >= boost["logit_threshold"])
    ref = (y == 1) & opened & pos & ~direct
    groups = (
        [ref]
        + [ref & (src == k) for k in np.unique(src) if (ref & (src == k)).sum() >= 20]
        + [ref & (fam == k) for k in ("ssrf", "xss") if (ref & (fam == k)).sum() >= 20]
    )
    # Keep at least 99.9% of the observed confirmation true positives in each supported stratum.
    low = min(quantile_low(a, mask, 0.001) for mask in groups)
    old["gate"]["logit_threshold"] = gate
    old["confirm"]["attack_probability_threshold"] = threshold
    return {
        "format": "secvec-waf-cascade-v2",
        "gate": old["gate"],
        "confirm": old["confirm"],
        "family": family,
        "ordinary_probability_threshold": ordinary,
        "fast_accept": fast,
        "confirm_boost": boost,
        "fast_reject_logit": low,
    }


def train(base, quality, encoder, out):
    old = reference(base)
    seen = set()
    x, f, c, y, s, fam = data(base, quality, "train", seen)
    p = native_scores(encoder, base, x, y)
    hard = (p >= old["confirm"]["attack_probability_threshold"]) & (
        tree_logits(old["gate"], f) >= old["gate"]["logit_threshold"]
    )
    weight = weights(y, s, fam, hard)
    family = fit_family(c, y, s, fam)
    fast = fit_head(np.hstack((f, c)), y, weight, "waf-fast-content-v1")
    boost = fit_head(np.hstack((x[:, :128], c)), y, weight, "waf-request-content-v1")
    cal = data(base, quality, "calibration", seen)
    model = calibrate(
        old, family, fast, boost, cal, native_scores(encoder, base, cal[0], cal[3])
    )
    out.write_text(json.dumps(model, separators=(",", ":"), allow_nan=False) + "\n")


def decisions(doc, x, f, c, p):
    if doc["format"] == "secvec-waf-cascade-v3":
        raise ValueError("v3 requires field-local inputs; use recall_eval.py")
    gate = tree_logits(doc["gate"], f) >= doc["gate"]["logit_threshold"]
    if doc["format"] == "secvec-waf-cascade-v1":
        return gate & (p >= doc["confirm"]["attack_probability_threshold"]), gate
    a = tree_logits(doc["fast_accept"], np.hstack((f, c)))
    direct = gate & (
        (a >= doc["fast_accept"]["logit_threshold"])
        | (tree_logits(doc["family"], c) >= doc["family"]["logit_threshold"])
    )
    second = gate & ~direct & (a >= doc["fast_reject_logit"])
    w = tree_logits(doc["confirm_boost"], np.hstack((x[:, :128], c)))
    return direct | (
        second
        & (
            (
                p
                >= np.where(
                    marked_content(c),
                    doc["confirm"]["attack_probability_threshold"],
                    doc["ordinary_probability_threshold"],
                )
            )
            | (w >= doc["confirm_boost"]["logit_threshold"])
        )
    ), second


def counts(y, p):
    return {
        "tp": int(p[y == 1].sum()),
        "positive": int((y == 1).sum()),
        "fp": int(p[y == 0].sum()),
        "benign": int((y == 0).sum()),
    }


def results(y, s, fam, p):
    return {
        "overall": counts(y, p),
        "source": {k: counts(y[s == k], p[s == k]) for k in np.unique(s)},
        "family": {
            k: [int(p[fam == k].sum()), int((fam == k).sum())] for k in ("ssrf", "xss")
        },
    }


def evaluate(base, quality, encoder, model, out):
    doc = json.loads(model.read_text())
    old = reference(base)
    if doc["confirm"]["svmodel"] != old["confirm"]["svmodel"]:
        raise ValueError(
            "evaluation requires the native head embedded in the reference cascade"
        )
    seen = set()
    report = {}
    splits = (
        SPLITS
        + AUX_SPLITS
        + (("blind",) if (quality / "blind.parquet").exists() else ())
    )
    for split in splits:
        x, f, c, y, s, fam = data(base, quality, split, seen)
        if split == "train":
            continue
        native = native_scores(encoder, base, x, y)
        before, _ = decisions(old, x, f, c, native)
        after, second = decisions(doc, x, f, c, native)
        report[split] = {
            "before": results(y, s, fam, before),
            "after": results(y, s, fam, after),
            "escalated": int(second.sum()),
            "gained": counts(y, after & ~before),
            "lost": counts(y, before & ~after),
        }
    write_json(out, report)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["fit", "evaluate"])
    for key in ("base", "quality", "out", "encoder"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument(
        "--model",
        type=Path,
        default=Path(__file__).with_name("waf-cascade-low-fp.json"),
    )
    a = parser.parse_args()
    enc = a.encoder.resolve()
    if a.action == "fit":
        train(a.base, a.quality, enc, a.out)
    else:
        evaluate(a.base, a.quality, enc, a.model, a.out)
