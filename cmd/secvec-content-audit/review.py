"""Compare request decisions on review candidates, never fit on rescored traffic.

Example (private one-pass exports including multi, selected, review, content)
  python3 review.py --train matrices/train --calibration matrices/calibration \
    --validation matrices/validation --evaluate matrices/other-site

Create project, time, origin and template splits BEFORE export. The additional
value-vector purge here cannot infer these relationships. Use source labels
only. Outputs are conditional on the first stage, not end-to-end rates. This
diagnostic never exports a production model or opens a blind set implicitly.
"""

import argparse
import hashlib
import json
import struct
from pathlib import Path

from audit import matrix
from fit import CLASSES, COMPACT, HistGradientBoostingClassifier, np, sklearn
from scipy.special import expit
from sklearn.metrics import average_precision_score

HERE = Path(__file__).resolve().parents[2]
# The old vector occupies 0..191. Decisions and authorization are
# retained outside x. No key sketches, request IDs, names or host identity.
ROW = np.dtype(
    [("group", "<u8"), ("y", "u1"), ("perm", "u1"), ("old", "u1"), ("x", "<f4", (373,))]
)
CUE = list(range(192))
DENSE = list(range(192, 288))
LITE = [192 + i for i in COMPACT] + [288]
CONTEXT = list(range(289, 321))
PEERS = list(range(321, 353))
SCORES = list(range(353, 373))
VARIANTS = {
    "192": CUE,
    "text": CUE + DENSE[:16] + DENSE[64:72],
    "complexity": CUE + DENSE[16:32],
    "syntax": CUE + DENSE[32:64],
    "classes": CUE + SCORES,
    "224": CUE + LITE[::2],
    "256": CUE + LITE,
    "full": CUE + DENSE,
    "global": CUE + LITE + CONTEXT,
    "peers": CUE + LITE + PEERS,
    "320": CUE + LITE + CONTEXT + PEERS,
}


def content_head(path):
    b = path.read_bytes()
    tag, d, k, mask = struct.unpack_from("<8sHHI", b)
    if (
        tag != b"SVCNT001"
        or k != len(CLASSES)
        or d != len(COMPACT)
        or list(b[16 : 16 + d]) != COMPACT
        or mask >> k
        or hashlib.sha256(b[:-32]).digest() != b[-32:]
    ):
        raise ValueError("incompatible content head")
    weights = np.frombuffer(b[16 + d : -32], dtype="<f4").reshape(1 + 3 * d, k)
    if not np.isfinite(weights).all():
        raise ValueError("nonfinite weights")

    def predict(z):
        x = z[:, COMPACT]
        w = weights[1:].reshape(d, 3, k)
        v = (
            weights[0]
            + x @ w[:, 0]
            + (x / (x + 0.025)) @ w[:, 1]
            + (x != 0).astype("f") @ w[:, 2]
        )
        return expit(v) * np.array([(mask >> i) & 1 for i in range(k)])

    return predict, hashlib.sha256(b).hexdigest()


def key(r):
    return r["seq"].astype("u8") << 32 | r["field"].astype("u4")


def join(r, z):
    keys = key(z)
    wanted = key(r)
    order = keys.argsort()
    hit = keys.searchsorted(wanted, sorter=order)
    p = np.minimum(hit, max(0, len(keys) - 1))
    if len(wanted) and (not len(keys) or not np.array_equal(keys[order[p]], wanted)):
        raise ValueError("incomplete review join")
    if len(keys) > 1 and (np.diff(keys[order]) == 0).any():
        raise ValueError("duplicate field observation")
    return order[p]


def peers(r, selected):
    # Maximum and absolute difference to the strongest other retained
    # value in the same request. Supplemental names do not vote twice.
    sel = selected[selected["flags"] & 8 == 0]
    own = join(r, sel)
    if len(sel) > 1 and (sel["seq"][1:] < sel["seq"][:-1]).any():
        raise ValueError("unsorted retained fields")
    dims = [6, 9, 12, 14, 23, 27, 28, 30, 33, 60, 66, 74, 76, 78, 79, 84]
    val = sel["x"][:, dims]
    out = np.zeros((len(r), 32), dtype="f")
    lo = sel["seq"].searchsorted(r["seq"])
    hi = sel["seq"].searchsorted(r["seq"], side="right")
    for i, (a, b, j) in enumerate(zip(lo, hi, own)):
        if b - a <= 1:
            continue
        if j > a:
            out[i, :16] = val[a:j].max(axis=0)
        if j + 1 < b:
            out[i, :16] = np.maximum(out[i, :16], val[j + 1 : b].max(axis=0))
        out[i, 16:] = np.abs(out[i, :16] - val[j])
    return out


def read(path, head, group):
    meta = json.loads((path / "manifest.json").read_bytes())
    if meta["version"] != 1 or meta["mode"] != "http":
        raise ValueError("not a v1 HTTP export")

    def stage(k):
        return matrix(path, k, meta["stages"][k])

    doc = stage("index")
    multi = stage("multi")
    r = stage("review")
    seq = r["seq"]
    if (
        not np.array_equal(doc["seq"], np.arange(len(doc)))
        or not np.array_equal(doc["seq"], multi["seq"])
        or (doc["label"] > 1).any()
    ):
        raise ValueError("broken request index")
    content, selected = stage("content"), stage("selected")
    for z in (multi, r, content, selected):
        if (
            (z["seq"] >= len(doc)).any()
            or not np.array_equal(z["id"], doc["id"][z["seq"]])
            or (z["label"] != 255).any()
        ):
            raise ValueError("broken request link")
    if (
        (seq[1:] < seq[:-1]).any()
        or len(np.unique(key(r))) != len(r)
        or (r["field"] < 0).any()
    ):
        raise ValueError("invalid review candidates")
    if ((r["flags"] | doc["flags"][seq]) & (1 << 10)).any():
        raise ValueError("incomplete review candidate")
    a = np.zeros(len(r), dtype=ROW)
    a["group"] = seq.astype("u8") + (group << 32)
    a["y"] = doc["label"][seq]
    a["perm"] = r["flags"] >> 8 & 3
    a["old"] = doc["flags"][seq] >> 11 & 3
    if (a["perm"] == 3).any() or (a["old"] == 3).any():
        raise ValueError("conflicting decisions")
    idx = join(r, content)
    if any(
        not np.array_equal(content[k][idx], r[k])
        for k in ("location", "container", "size")
    ):
        raise ValueError("broken content link")
    x = a["x"]
    x[:, :192] = r["x"]
    x[:, 192:288] = content["x"][idx]
    # Relative shrinkage after normalization complements compact raw stats.
    x[:, 288] = x[:, 192 + 95]
    x[:, CONTEXT] = multi["x"][seq][
        :, [*range(48, 60), *range(104, 114), *range(114, 119), *range(123, 128)]
    ]
    x[:, PEERS] = peers(r, selected)
    x[:, SCORES] = head(x[:, 192:288])
    if not np.isfinite(x).all():
        raise ValueError("nonfinite features")
    return a, meta


def starts(a):
    return (
        np.flatnonzero(np.r_[True, a["group"][1:] != a["group"][:-1]])
        if len(a)
        else np.empty(0, dtype=int)
    )


def isolate(parts):
    # Reject entire groups on a repeated local value vector, including
    # repeats with a new request context. Fit only single-cue requests.
    blocked = set()
    out = []
    for j in (2, 1, 0):
        rows = parts[j]
        idx = starts(rows)
        drop = set()
        if j == 0:
            drop.update(rows["group"][idx[np.diff(np.r_[idx, len(rows)]) != 1]])
        keys = [x[:160].tobytes() for x in rows["x"]]
        drop.update(g for g, k in zip(rows["group"], keys) if k in blocked)
        blocked.update(keys)
        p = rows[~np.isin(rows["group"], list(drop))]
        if len(np.unique(p["y"])) != 2:
            raise ValueError("each partition must contain both labels")
        out.append(p)
    return out[::-1]


def reduce(a, s):
    idx = starts(a)
    # One corroborated high vote may alert. Every cue must allow a pass.
    lo = np.maximum.reduceat(np.where(a["perm"] & 1, s, np.inf), idx)
    hi = np.maximum.reduceat(np.where(a["perm"] & 2, s, -np.inf), idx)
    return a["y"][idx], lo, hi, a["old"][idx], np.maximum.reduceat(s, idx)


def thresholds(a, s):
    y, lo, hi, _, _ = reduce(a, s)
    pos = lo[(y == 1) & np.isfinite(lo)]
    neg = hi[(y == 0) & np.isfinite(hi)]
    # No counterexamples to calibrate against means no permission to act.
    return {
        "low": min(-2.0, float(pos.min()) - 0.5) if len(pos) else None,
        "high": max(4.5, float(neg.max()) + 0.4) if len(neg) else None,
        "positive_pass_controls": len(pos),
        "negative_alert_controls": len(neg),
    }


def metrics(a, s, cuts):
    y, lo, hi, old, score = reduce(a, s)
    pred = np.ones(len(y), dtype="u1")
    if cuts["low"] is not None:
        pred[lo < cuts["low"]] = 0
    if cuts["high"] is not None:
        pred[hi >= cuts["high"]] = 2
    transition = np.bincount(y * 9 + old * 3 + pred, minlength=18).reshape(2, 3, 3)
    return {
        "transition": transition.tolist(),
        "ap": float(average_precision_score(y, score))
        if len(np.unique(y)) > 1
        else None,
        "pass_eligible": np.bincount(y[np.isfinite(lo)], minlength=2).tolist(),
        "alert_eligible": np.bincount(y[np.isfinite(hi)], minlength=2).tolist(),
    }


def compare(parts, dev, columns):
    tr, cal, val = parts
    m = HistGradientBoostingClassifier(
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
    m.fit(tr["x"][:, columns], tr["y"])

    def predict(a):
        return (
            m.decision_function(a["x"][:, columns])
            if len(a)
            else np.array([], dtype="d")
        )

    cuts = thresholds(cal, predict(cal))
    return {
        "width": len(columns),
        "cuts": cuts,
        "validation": metrics(val, predict(val), cuts),
        "development": {k: metrics(v, predict(v), cuts) for k, v in dev.items()},
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for k in ["train", "calibration", "validation"]:
        p.add_argument("--" + k, nargs="+", type=Path, required=True)
    p.add_argument("--evaluate", nargs="*", type=Path, default=[])
    p.add_argument("--content", type=Path, default=HERE / "assets/content_v2.svc")
    args = p.parse_args()
    head, digest = content_head(args.content)
    sources = {}
    seen = set()

    def load(d, s):
        a, m = read(d, head, len(sources))
        if d.name in sources or m["input_sha256"] in seen:
            raise ValueError("duplicate dataset")
        seen.add(m["input_sha256"])
        sources[d.name] = {
            "partition": s,
            "input_sha256": m["input_sha256"],
            "revision": m["revision"],
            "manifest_sha256": hashlib.sha256(
                (d / "manifest.json").read_bytes()
            ).hexdigest(),
            "candidates": len(a),
        }
        return a

    raw = [
        np.concatenate([load(k, s) for k in getattr(args, s)])
        for s in ("train", "calibration", "validation")
    ]
    parts = isolate(raw)
    dev = {k.name: load(k, "development") for k in args.evaluate}
    report = {
        "version": 1,
        "scope": "eligible review requests only",
        "transition_axes": [
            "label: benign/attack",
            "old: pass/review/alert",
            "new: pass/review/alert",
        ],
        "sklearn": sklearn.__version__,
        "numpy": np.__version__,
        "content_sha256": digest,
        "sources": sources,
        "isolated": [
            np.bincount(a["y"][starts(a)], minlength=2).tolist() for a in parts
        ],
        "variants": {k: compare(parts, dev, cols) for k, cols in VARIANTS.items()},
    }
    print(json.dumps(report, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()
