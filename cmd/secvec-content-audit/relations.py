"""Compare field, peer and normalized distributions offline (NumPy only).

Export field,selected,content,normalized,position (HTTP), or
payload,content,normalized,position (Payload) with secvec-content-audit.
Run python3 relations.py /private/matrix [--out /private/relations.npz].
The archive is private. Keys identify rows, never use them as features.
Each column reports its own support. Missing observations are NaN in the
archive and null in the summary, distinct from an observed zero distance.
No dispositions, labels, model scores or input strings are exported.
"""

import argparse
import json
from pathlib import Path

import numpy as np
from audit import load

# http_multi.go globalMeans, in order. The other global prefix columns
# include pooled maxima and window summaries which cannot be subtracted.
MEANS = [0, 1, 2, 3, 4, 6, 8, 9, 12, 16, 18, 19]
SIGNALS = np.r_[24:40, 64:76, 84:88]
RAW = [2, 3, 8, 9, 72, 75, 81, 87]
DECODED = [2, 3, 4, 5, 22, 23, 24, 25]
IDENTIFIER = 1 << 3


def numeric(x):
    """Summarize nonnegative activations on a shared scale, O(d log d)."""
    v = np.asarray(x, dtype="f8")
    if v.ndim != 2 or v.shape[1] < 2 or not np.isfinite(v).all() or (v < 0).any():
        raise ValueError("invalid activation subspace")
    n = v.shape[1]
    s = np.sort(v, axis=1)
    # Each x[i] enters i distances with + sign and n-1-i with - sign.
    distance = 2 * (s @ (2 * np.arange(n) - n + 1)) / (n * (n - 1))
    mass = v.sum(1)
    std = v.std(1)
    p = v / np.where(mass > 0, mass, np.nan)[:, None]
    concentration = (p * p).sum(1)
    return {
        "mean": mass / n,
        "maximum": s[:, -1],
        "active": (v >= 0.1).sum(1),
        "gmd": distance,
        "variance": std * std,
        "std": std,
        "cv": std * n / np.where(mass > 0, mass, np.nan),
        "concentration": concentration,
        "entropy": -(p * np.log2(np.maximum(p, 1e-30))).sum(1) / np.log2(n),
        "gap": s[:, -1] - s[:, -2],
        "effective": 1 / concentration,
        "sparsity": (v == 0).mean(1),
    }


def keys(rows):
    if (rows["field"] < 0).any():
        raise ValueError("expected local rows")
    return rows["seq"].astype("u8") << 32 | rows["field"].astype("u4")


def locate(wanted, source, *, decoded=False):
    """Map sparse observations by document and ordinal, never by value."""
    ids = keys(source)
    order = ids.argsort()
    ids = ids[order]
    q = keys(wanted)
    if (ids[1:] == ids[:-1]).any() or len(np.unique(q)) != len(q):
        raise ValueError("ambiguous field ordinal")
    i = np.searchsorted(ids, q)
    if (i >= len(ids)).any() or not np.array_equal(ids[i], q):
        raise ValueError("unmatched field")
    idx = order[i]
    # Only the normalized stage reports a decoded byte length.
    for k in ["id", "location", "container"] + ([] if decoded else ["size"]):
        if not np.array_equal(wanted[k], source[k][idx]):
            raise ValueError("inconsistent field metadata")
    return idx


def unit(x):
    n = np.linalg.norm(x, axis=1)
    return np.divide(
        x, n[:, None], out=np.zeros_like(x), where=n[:, None] > 1e-12
    ), n > 1e-12


def cosine(a, b):
    u, v = unit(a), unit(b)
    return np.where(u[1] & v[1], np.clip(1 - (u[0] * v[0]).sum(1), 0, 2), np.nan)


def grouped(rows, groups):
    _, inv = np.unique(groups, return_inverse=True)
    inv = inv.ravel()
    count = np.bincount(inv)
    total = np.zeros((len(count), rows.shape[1]), dtype="f8")
    np.add.at(total, inv, rows)
    return inv, count, total


def leave(rows, groups, own):
    """Exclude only the current field, retaining identical siblings."""
    inv, count, total = grouped(rows, groups)
    g = inv[own]
    n = count[g] - 1
    v = rows[own]
    others = total[g] - v
    outside = cosine(v, others)
    inside = cosine(v, total[g])
    drift = np.abs(v - others / np.maximum(n[:, None], 1)).mean(1)
    return {
        "peers": n,
        "inclusive": inside,
        "exclusive": outside,
        "self_bias": outside - inside,
        "drift": np.where(n > 0, drift, np.nan),
    }


def retained(x, seq):
    """Mean distance to other nonzero winners, then moments over winners.

    Dot each unit vector into the sum of the other unit vectors. This
    takes O(K*d) after grouping, with no K by K distance matrix.
    """
    u, ok = unit(x)
    inv, _, sums = grouped(u, seq)
    n = np.bincount(inv, weights=ok)
    valid = (n[inv] > 1) & ok
    d = 1 - (u * (sums[inv] - u)).sum(1) / np.maximum(n[inv] - 1, 1)
    d = np.where(valid, np.clip(d, 0, 2), 0)
    avg = np.bincount(inv, d) / np.maximum(n, 1)
    var = np.bincount(inv, d * d) / np.maximum(n, 1) - avg * avg
    mx = np.zeros(len(n))
    np.maximum.at(mx, inv, d)

    def repeat(v):
        return np.where(n[inv] > 1, v[inv], np.nan)

    return {
        "distance": np.where(valid, d, np.nan),
        "maximum": repeat(mx),
        "mean": repeat(avg),
        "variance": repeat(np.maximum(0, var)),
    }


def horizontal(fields, selected):
    # The identifier of a value cannot cast another vote for that value.
    f = fields[(fields["flags"] & IDENTIFIER) == 0]
    k = selected[(selected["flags"] & IDENTIFIER) == 0]
    i = locate(k, f)
    x = f["x"][:, MEANS].astype("f8")
    seq = f["seq"].astype("u8")
    part = (seq << 16) | (f["location"].astype("u8") << 8) | f["container"]
    roles = k["x"][:, 94] * 9
    if not np.isfinite(roles).all() or ((roles < 0) | (roles > 9)).any():
        raise ValueError("invalid field role")
    role = (seq[i] << 8) | np.rint(roles).astype("u8")
    # For evidence use the 16 primitive scores only. The 32-signal
    # numerical control contains composite coordinates from the same hits.
    a = f["x"][:, 24:40].astype("f8")
    obs = {
        "global": leave(x, seq, i),
        "part": leave(x, part, i),
        "role": leave(x[i], role, np.arange(len(i))),
        "primitive": leave(a, seq, i),
        "top": retained(x[i], seq[i]),
    }
    return k, {name + "_" + key: v for name, g in obs.items() for key, v in g.items()}


def project(mode, a):
    base = a[{"http": "field", "payload": "payload"}[mode]]
    if mode == "http":
        rows, z = horizontal(base, a["selected"])
    else:
        rows, z = base, {}
    i = locate(rows, base)
    z.update(numeric(base["x"][i][:, SIGNALS]))
    if "normalized" in a:
        c, d = a["content"], a["normalized"]
        locate(c, base)
        j = locate(d, c, decoded=True)
        if (d["x"][:, 0] <= 0).any() or (c["x"][j, 0] <= 0).any():
            raise ValueError("invalid content observation")
        raw = c["x"][j][:, RAW].astype("f8")
        norm = d["x"][:, DECODED].astype("f8")
        at = locate(d, base, decoded=True)
        for name, v in {
            "view_cosine": cosine(raw, norm),
            "view_drift": np.abs(raw - norm).mean(1),
        }.items():
            values = np.full(len(base), np.nan)
            values[at] = v
            z[name] = values[i]
    if "position" in a:
        p = a["position"]
        at = locate(p, base)
        for name, j, minimum in (
            ("ends", 0, 0),
            ("span", 6, 1),
            ("distance", 8, 2),
            ("gap_variance", 9, 3),
        ):
            values = np.full(len(base), np.nan)
            values[at] = np.where(p["x"][:, 0] >= minimum, p["x"][:, j], np.nan)
            z["position_" + name] = values[i]
    return rows, z


def distance_support(features):
    """Separate magnitude from dispersion at a fixed number of nonzero sites.

    For one nonzero coordinate, GMD is exactly twice the mean. With k
    equal nonzero coordinates the ratio GMD / (2 * mean) is (d-k)/(d-1).
    Count every positive term contributing to GMD, including weak signals
    below the threshold used to select rows. Sites need not be independent.
    """
    use = features["maximum"] >= 0.1
    g, m = features["gmd"][use], features["mean"][use]
    support = np.rint((1 - features["sparsity"][use]) * len(SIGNALS)).astype(int)

    def pearson(x, y):
        if len(x) < 2 or not np.ptp(x) or not np.ptp(y):
            return None
        return float(np.corrcoef(x, y)[0, 1])

    buckets = []
    for count in np.unique(support):
        mask = support == count
        x, y = g[mask], m[mask]
        buckets.append(
            {
                "nonzero": int(count),
                "rows": len(x),
                "mean_gmd_over_twice_mean": float((x / (2 * y)).mean()),
                "pearson": pearson(x, y),
            }
        )
    return {
        "active_rows": len(g),
        "active_gmd_mean_pearson": pearson(g, m),
        "active_gmd_by_support": buckets,
    }


def summarize(meta, rows, features):
    columns = {}
    for k, v in features.items():
        x = v[np.isfinite(v)]
        columns[k] = {"observed": len(x), "mean": float(x.mean()) if len(x) else None}
    return {
        "version": 1,
        "mode": meta["mode"],
        "input_sha256": meta["input_sha256"],
        "revision": meta.get("revision"),
        "rows": len(rows),
        **distance_support(features),
        "columns": columns,
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("matrix", type=Path)
    p.add_argument("--out", type=Path)
    args = p.parse_args()
    meta, a = load(args.matrix)
    rows, z = project(meta["mode"], a)
    report = summarize(meta, rows, z)
    if args.out:
        with args.out.open("xb") as out:
            np.savez(out, seq=rows["seq"], field=rows["field"], **z)
    print(json.dumps(report, allow_nan=False, sort_keys=True))


if __name__ == "__main__":
    main()
