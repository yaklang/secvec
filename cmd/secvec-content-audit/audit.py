"""Measure content feature activity and direct forest sensitivity offline.

go run -tags 'minirehs_regions secvec_training' ./cmd/secvec-content-audit \
    -out /private/matrix < /private/frames.bin
python3 audit.py /private/matrix > /private/diagnostics.json

Requires Python 3.11+ and NumPy. Rows refer to eligible stages, not counts
of production tree evaluations. A perturbation changes only the coordinates
at the chosen forest, not ranking, other evidence or downstream decisions.
Only multi has HTTP ground truth. Fields NEVER inherit a request label.
"""

import argparse
import hashlib
import json
import struct
from pathlib import Path

import numpy as np

MODELS = {
    "field": ("http_rank.svhf", b"SVHRNK01", 88),
    "selected": ("http_param.svhp", b"SVHTTP01", 120),
    "multi": ("http_multi.svhf", b"SVHREQ01", 248),
    "value": ("http_value.svhf", b"SVHVAL01", 160),
    "review": ("http_review.svhf", b"SVHREV01", 192),
    "payload": ("payload_context_v2.svhf", b"SVPCX001", 136),
}
GROUPS = {
    "natural": [6],
    "entropy": [9, 10],
    "symbols": [11, 12],
    "sequence": [13, 14, 15, 23],
    "prose": [76],
    "code": [77, 78, 79],
    "structured": [80, 81],
}
PRE = [101, 98, 99, 100]
POST = [76, 77, 78, 79]
FOCUS = [d for group in GROUPS.values() for d in group]
MEANS = {6: 53, 9: 55, 12: 56}


def matrix(path, stage, info):
    dt = np.dtype(
        [
            ("seq", "<u4"),
            ("id", "<u4"),
            ("field", "<i4"),
            ("size", "<u4"),
            ("location", "u1"),
            ("container", "u1"),
            ("label", "u1"),
            ("reserved", "u1"),
            ("flags", "<u4"),
            ("x", "<f4", (info["width"],)),
        ]
    )
    with (path / (stage + ".bin")).open("rb") as f:
        if f.seek(0, 2) != dt.itemsize * info["rows"]:
            raise ValueError("wrong matrix size")
        f.seek(0)
        if hashlib.file_digest(f, "sha256").hexdigest() != info["sha256"]:
            raise ValueError("checksum mismatch")
        if not info["rows"]:
            return np.empty(0, dtype=dt)
        return np.memmap(f, dtype=dt, mode="r", shape=(info["rows"],))


def load(path):
    meta = json.loads((path / "manifest.json").read_bytes())
    if meta["version"] != 1 or set(meta["stages"]) - MODELS.keys() - {
        "index",
        "content",
        "normalized",
        "position",
    }:
        raise ValueError("unknown audit schema")
    a = {k: matrix(path, k, v) for k, v in meta["stages"].items()}
    doc = a["index"]
    if not np.array_equal(doc["seq"], np.arange(len(doc))) or (doc["label"] > 1).any():
        raise ValueError("invalid document index")
    for k, v in a.items():
        if k != "index" and (
            (v["label"] != 255).any()
            or not np.array_equal(v["id"], doc["id"][v["seq"]])
        ):
            raise ValueError("invalid feature join")
    return meta, a


def forest(path, stage):
    name, magic, dim = MODELS[stage]
    data = (path / name).read_bytes()
    if hashlib.sha256(data[:-32]).digest() != data[-32:]:
        raise ValueError("bad model checksum")
    head = struct.Struct("<8sHHdddd")
    tag, w, n, bias, weak, cut, high = head.unpack_from(data)
    if tag != magic or w != dim or not 0 < n <= 1024 or not weak <= cut <= high:
        raise ValueError("model mismatch")
    offset = head.size
    splits = np.zeros(w, dtype=int)
    uses = splits.copy()
    trees = []
    node = struct.Struct("<BBBd")
    for _ in range(n):
        count = data[offset]
        offset += 1
        nodes = [node.unpack_from(data, offset + node.size * i) for i in range(count)]
        offset += count * node.size
        dims = set()
        for i, (d, l, r, t) in enumerate(nodes):
            if d != 255:
                if d >= w or not i < l < count or not i < r < count:
                    raise ValueError("bad tree")
                dims.add(d)
                splits[d] += 1
        uses[list(dims)] += 1
        trees.append((dims, nodes))
    if offset != len(data) - 32:
        raise ValueError("trailing bytes")
    return (
        trees,
        bias,
        cut,
        {
            "sha256": hashlib.sha256(data).hexdigest(),
            "trees": n,
            "split_nodes": splits.tolist(),
            "tree_uses": uses.tolist(),
        },
    )


def leaves(nodes, x):
    y = np.empty(len(x))
    work = [(0, np.arange(len(y)))]
    while work:
        i, idx = work.pop()
        d, l, r, t = nodes[i]
        if d == 255:
            y[idx] = t
        else:
            # Match Go's float64(float32) <= double, including near ties.
            left = x[idx, d].astype(np.float64) <= t
            if left.any():
                work.append((l, idx[left]))
            if not left.all():
                work.append((r, idx[~left]))
    return y


def metrics(m, cut, y):
    alerts = m >= cut
    p = y == 1
    result = {
        "tp": int((alerts & p).sum()),
        "fp": int((alerts & ~p).sum()),
        "logloss": float((np.logaddexp(0, m) - y * m).mean()),
    }
    if p.any() and not p.all():
        # Pairwise ranking with half credit on exact ties.
        neg = np.sort(m[~p])
        result["auc"] = float(
            (np.searchsorted(neg, m[p]) + np.searchsorted(neg, m[p], "right")).mean()
            / (2 * len(neg))
        )
    return result


def sensitivity(stage, x, y, rng, repeats, assets):
    trees, bias, cut, out = forest(assets, stage)
    if not len(x):
        return out
    cache = [leaves(nodes, x) for _, nodes in trees]
    m = sum(cache, np.full(len(x), bias))
    if y is not None:
        out["baseline"] = metrics(m, cut, y)
        out["positive"] = int(y.sum())
    groups = {k: list(v) for k, v in GROUPS.items()}
    if stage == "multi":
        for v in groups.values():
            v.extend([d + 128 for d in v] + [MEANS[d] for d in v if d in MEANS])
    if stage == "payload":
        groups["preconditions"] = PRE
    out["groups"] = {}
    permutations = [rng.permutation(len(x)) for _ in range(repeats)]
    for k, d in groups.items():
        active = [i for i, (dims, _) in enumerate(trees) if not dims.isdisjoint(d)]
        result = out["groups"][k] = {"dimensions": d, "trees": len(active)}
        if not active:
            continue

        def change(new, d=d, active=active):
            v = x.copy()
            v[:, d] = new
            altered = cache.copy()
            for i in active:
                altered[i] = leaves(trees[i][1], v)
            b = sum(altered, np.full(len(x), bias))
            r = {
                "mean_abs_delta": float(np.abs(b - m).mean()),
                "flips": int(((m >= cut) != (b >= cut)).sum()),
            }
            if y is not None:
                r.update(metrics(b, cut, y))
            return r

        result["zero"] = change(0)
        result["permute"] = [change(x[:, d][p]) for p in permutations]
    return out


def distribution(x, dims):
    v = x[:, dims].astype(np.float64)
    sd = v.std(0)
    z = (v - v.mean(0)) / np.where(sd == 0, 1, sd)
    corr = z.T @ z / len(x)
    return {
        "dimensions": dims,
        "mean": v.mean(0).tolist(),
        "std": sd.tolist(),
        "quantiles": np.quantile(v, [0, 0.05, 0.5, 0.95, 0.99, 1], axis=0).tolist(),
        "correlated": [
            [dims[i], dims[j], float(corr[i, j])]
            for i, j in zip(*np.where(np.triu(abs(corr), 1) >= 0.85))
        ],
    }


def activation(a, dims):
    counts = np.zeros((2, len(dims)), dtype=np.int64)
    for start in range(0, len(a), 8192):
        x = a["x"][start : start + 8192, dims]
        counts[0] += np.count_nonzero(x, axis=0)
        counts[1] += np.count_nonzero(x >= 0.99, axis=0)
    return {
        "rows": len(a),
        "dimensions": dims,
        "nonzero": counts[0].tolist(),
        "ge_099": counts[1].tolist(),
    }


def field_join(raw, kept):
    def key(a):
        return a["seq"].astype("u8") << 32 | a["field"].astype("u4")

    keys = key(raw)
    order = np.argsort(keys)
    wanted = key(kept)
    idx = order[np.searchsorted(keys, wanted, sorter=order)]
    if not np.array_equal(keys[idx], wanted):
        raise ValueError("missing field")
    for start in range(0, len(idx), 8192):
        ix = idx[start : start + 8192]
        if not np.array_equal(
            raw["x"][ix, :88], kept["x"][start : start + len(ix), :88]
        ):
            raise ValueError("retained prefix differs")
    before = raw["x"][:, PRE][idx]
    after = kept["x"][:, POST]
    return {
        "pre": np.count_nonzero(before, axis=0).tolist(),
        "post": np.count_nonzero(after, axis=0).tolist(),
        "code_pre": int(before[:, 1:].any(1).sum()),
        "code_post": int(after[:, 1:].any(1).sum()),
    }


def report(path, assets, limit, repeats, seed):
    meta, a = load(path)
    out = {
        "version": 1,
        "source": meta,
        "seed": seed,
        "limit": limit,
        "repeats": repeats,
        "stages": {},
    }
    doc = a["index"]
    for k, r in a.items():
        if k == "index":
            continue
        if k in {"content", "normalized", "position"}:
            out["stages"][k] = activation(r, list(range(r["x"].shape[1])))
            continue
        rng = np.random.default_rng(seed)
        dims = FOCUS.copy()
        if k == "multi":
            dims += list(MEANS.values()) + [d + 128 for d in FOCUS]
        if k in {"field", "payload"}:
            dims += PRE
        block = out["stages"][k] = activation(r, dims)
        if k == "field":
            f = r["flags"]
            block["fast"] = activation(r[f & 1 != 0], dims)
            block["identifier"] = activation(r[f & 8 != 0], dims)
        if "field" in a and k in {"selected", "value", "review"}:
            block["paired"] = field_join(a["field"], r)
        if not len(r):
            continue
        chosen = rng.choice(len(r), size=min(len(r), limit), replace=False)
        y = None
        if k == "multi":
            y = doc["label"][r["seq"][chosen]]
        if k == "payload":
            unique = np.bincount(r["seq"], minlength=len(doc)) == 1
            chosen = chosen[unique[r["seq"][chosen]]]
            y = doc["label"][r["seq"][chosen]]
        x = r["x"][chosen]
        block["sample"] = len(x)
        if len(x):
            block["distribution"] = distribution(x, dims)
        block["forest"] = sensitivity(k, x, y, rng, repeats, assets)
    return out


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("path", type=Path)
    p.add_argument(
        "--assets", type=Path, default=Path(__file__).resolve().parents[2] / "assets"
    )
    p.add_argument("--limit", type=int, default=16384)
    p.add_argument("--repeats", type=int, default=3)
    p.add_argument("--seed", type=int, default=731)
    args = p.parse_args()
    if min(args.limit, args.repeats) < 1:
        p.error("limit and repeats must be positive")
    print(json.dumps(report(**vars(args)), sort_keys=True, allow_nan=False))
