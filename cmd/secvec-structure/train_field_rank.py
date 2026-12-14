"""Fit an auxiliary SVFRNK01 HTTP value ensemble on offline, authorized data.

    python3 train_field_rank.py payload.bin parents.jsonl http.bin fields.jsonl out.svfr
    secvec-replay -field-rank out.svfr < development.frames

Use train_rank.py's SVSP0003 inputs for unique parents and disjoint benign
references. Render fit parents in neutral carriers. Run secvec-structure
-mode http -sequence -inner-languages all -field-profile -set-size N with
sufficient N to retain the full adaptive set. Supply one matching JSONL
line per training request with role "fit", numeric id, sha256, parent
(payload sha256), field (zero-based parser index, not selection rank), and
views (SHA-256 strings of the field's wire form and all interpreted views,
including the parent). Only use independently verified, lossless bindings.
Assign near duplicates to a single parent partition upstream. Exclude
conflicting renderings and missing targets before export, and keep them in
the evaluation denominators. Record these exclusions with the dataset.

Requires NumPy, SciPy, scikit-learn and LightGBM. Default training distils
out-of-fold parent margins into an HTTP model. Use --hard for the matched
control. No labels are inferred from request predictions. Field scores
summarize content evidence, with no business context or policy semantics.
"""

import argparse
import hashlib
import json
import struct
from itertools import combinations
from pathlib import Path

import lightgbm as lgb
import numpy as np
from scipy.special import expit
from threadpoolctl import threadpool_limits

import train_rank as H

# Slot offsets in SVSK0001 with sequence, inner and field profile enabled.
# The training projection uses the wire lexical prefix and two sets of
# ordered transitions plus their contrast. Ignore global features, names,
# outcomes, selection scores, and every other field in the request.
SLOT = np.dtype(
    {
        "names": ["index", "flags", "component", "param", "seq"],
        "formats": ["<u4", "<u4", "u1", ("<f4", 88), ("<f4", 96)],
        "offsets": [0, 8, 26, 32, 1728],
        "itemsize": 2500,
    }
)


def read_fields(path, manifest, digests, folds, *, joint=False):
    if joint:
        import joint_features

        dtype, required = joint_features.SLOT, 115
    else:
        dtype, required = SLOT, 19
    owners = dict(zip(digests, range(len(digests)), strict=True))
    seen = set()
    with path.open("rb") as f, manifest.open(encoding="utf-8") as lines:
        header = f.read(24)
        if len(header) != 24:
            raise ValueError("short field header")
        magic, n, options, prefix, size = struct.unpack("<8s4I", header)
        if (
            magic != b"SVSK0001"
            or not 1 <= n <= 256
            or (options, prefix, size) != (required, 4160, dtype.itemsize)
        ):
            raise ValueError("expected the adaptive field profile schema")
        rows, rest = divmod(path.stat().st_size - 24, prefix + 24 + n * size)
        if rest or not rows:
            raise ValueError("expected whole field observations")
        chosen = np.empty(rows, dtype=[(k, dtype.fields[k][0]) for k in dtype.names])
        parents = np.empty(rows, np.int64)
        for j, line in zip(range(rows), lines, strict=True):
            item = json.loads(line)
            i, length, flags, count = struct.unpack("<4I", f.read(16))
            f.seek(16, 1)
            digest = f.read(32).hex()
            f.seek(prefix - 64, 1)
            selected, written, _, omitted, issues, _ = struct.unpack("<5If", f.read(24))
            field = item["field"]
            if (
                type(item["id"]) is not int
                or item["id"] != i
                or item["sha256"] != digest
                or digest in seen
                or item["role"] != "fit"
                or type(field) is not int
                or not 0 <= field < count
                or length == 0
                or flags > 3
                or omitted
                or issues
                or not 0 < selected == written <= n
            ):
                raise ValueError("invalid, repeated or incomplete training request")
            seen.add(digest)
            h, views = item["parent"], item["views"]
            p = owners.get(h)
            if (
                p is None
                or digests[p] != h
                or folds[p] < 0
                or not isinstance(views, list)
                or h not in views
            ):
                raise ValueError("expected an attested fit parent")
            for key in [digest, *views]:
                if (
                    not isinstance(key, str)
                    or len(key) != 64
                    or bytes.fromhex(key).hex() != key
                    or owners.setdefault(key, p) != p
                ):
                    raise ValueError("conflicting or invalid view digest")
            slots = np.frombuffer(f.read(n * size), dtype, count=n)[:written]
            match = slots[slots["index"] == field]
            if len(match) != 1:
                raise ValueError("missing or repeated target")
            s = match[0]
            # SVFRNK01 keeps scalars and limited projections. The joint
            # projection filters them after every binding is checked.
            if (s["flags"] & (1 | 2 | 16 | 128 | 256 | 2048)) != 1 or s[
                "component"
            ] != 1:
                raise ValueError("expected the complete annotated value")
            chosen[j] = s
            parents[j] = p
    if joint:
        x, use = joint_features.fields(chosen)
        parents = parents[use]
    else:
        seq = chosen["seq"]
        x = np.column_stack(
            (chosen["param"], seq[:, 16:32], seq[:, 48:64], seq[:, 80:88])
        )
    if not np.isfinite(x).all():
        raise ValueError("nonfinite field features")
    return x, parents


def teacher_targets(payload, y, fold, strata, seed):
    """Exclude BOTH the student's holdout and the target parent's fold."""
    blocks = np.unique(fold[fold >= 0])
    if len(blocks) < 3:
        raise ValueError("distillation needs at least three fit folds")
    a = H.project(payload, "no-confirm")
    targets = {b: np.full(len(y), np.nan) for b in [*blocks, -1]}
    for u, v in combinations([*blocks, -1], 2):
        take = (fold >= 0) & (fold != u) & (fold != v)
        model = H.learn(a[take], y[take], strata[take], seed)
        for outer, inner in ((u, v), (v, u)):
            if inner >= 0:
                at = fold == inner
                targets[outer][at] = expit(model.decision_function(a[at]) / 1.75)
    return targets


def parent_weights(parents, y, strata):
    ids, back, copies = np.unique(parents, return_inverse=True, return_counts=True)
    mass = H.balance(y[ids], strata[ids])
    return mass[back] / copies[back]


def fit_wire(x, parents, y, fold, strata, seed, soft):
    params = {
        "objective": "cross_entropy",
        "num_leaves": 13,
        "max_depth": 5,
        "min_data_in_leaf": 7,
        "max_bin": 96,
        "learning_rate": 0.115,
        "feature_fraction_bynode": 0.90,
        "lambda_l2": 0.8,
        "num_threads": 1,
        "force_col_wise": True,
        "deterministic": True,
        "seed": seed,
        "verbosity": -1,
    }
    margin = np.full(len(x), np.nan)
    for block in [*np.unique(fold[fold >= 0]), -1]:
        train = fold[parents] != block
        ids = parents[train]
        target = y[ids].astype("f8")
        if soft is not None:
            target = 0.6 * target + 0.4 * soft[block][ids]
        if not np.isfinite(target).all():
            raise ValueError("missing out-of-fold teacher prediction")
        weight = parent_weights(ids, y, strata)
        data = lgb.Dataset(x[train], label=target, weight=weight)
        model = lgb.train(params, data, num_boost_round=64)
        if not train.all():
            margin[~train] = model.predict(x[~train], raw_score=True, num_threads=1)
    if not np.isfinite(margin).all():
        raise ValueError("nonfinite field margins")
    pos = np.sort(margin[y[parents] == 1])
    # Only the weak cut is used on wire. No separate high band is fitted.
    weak = float(pos[len(pos) // 100])
    decision = float(pos[len(pos) * 3 // 100])
    return model, (weak, decision, decision), margin


def seal(body):
    return bytes(body) + hashlib.sha256(body).digest()


def emit_node(nodes, node):
    i = len(nodes)
    if "leaf_value" in node:
        nodes.append((None, 0, 0, node["leaf_value"]))
    else:
        if node["decision_type"] != "<=" or node["missing_type"] == "Zero":
            raise ValueError("unrepresentable field split")
        nodes.append(None)
        left = emit_node(nodes, node["left_child"])
        right = emit_node(nodes, node["right_child"])
        nodes[i] = node["split_feature"], left, right, node["threshold"]
    return i


def encode_booster(model, cuts, magic, width, columns):
    """Use <= on finite numeric features, with the bias in the first tree."""
    dump = model.dump_model()
    if (
        dump["num_class"] != 1
        or dump["num_tree_per_iteration"] != 1
        or dump["average_output"]
        or dump["max_feature_idx"] != len(columns) - 1
        or len(set(columns)) != len(columns)
        or any(not 0 <= i < width for i in columns)
        or not 0 < len(dump["tree_info"]) <= 1024
    ):
        raise ValueError("expected a single numeric forest with valid columns")
    wide = width > 255
    record = struct.Struct("<HBBd" if wide else "<BBBd")
    leaf = 65535 if wide else 255
    body = bytearray(
        struct.pack("<8sHHdddd", magic, width, len(dump["tree_info"]), 0, *cuts)
    )
    for tree in dump["tree_info"]:
        nodes = []
        emit_node(nodes, tree["tree_structure"])
        if len(nodes) > 255:
            raise ValueError("tree exceeds the binary node limit")
        body.extend(struct.pack("<B", len(nodes)))
        for col, left, right, value in nodes:
            feature = leaf if col is None else columns[col]
            body.extend(record.pack(feature, left, right, value))
    return seal(body)


def encode_wire(model, cuts):
    return encode_booster(model, cuts, b"SVFWIR01", 128, range(128))


def encode_reference(model, cuts):
    return H.encode(model, H.LEX, cuts, magic=b"SVFLEX01", width=88)


def bundle(pairs):
    if len(pairs) not in (1, 3, 5):
        raise ValueError("expected one, three or five pairs")
    data = bytearray(struct.pack("<8sI", b"SVFRNK01", len(pairs)))
    for a, b in pairs:
        for forest in (a, b):
            data.extend(struct.pack("<I", len(forest)))
            data.extend(forest)
    return seal(data)


def train(parent_data, field_data, seeds, hard):
    x, y, fold, strata, _ = parent_data
    field, parents = field_data
    if len(seeds) not in (1, 3, 5) or len(set(seeds)) != len(seeds):
        raise ValueError("expected one, three or five distinct seeds")
    if np.any(fold[parents] < 0):
        raise ValueError("calibration parent in field fit")
    pairs, stats = [], []
    for seed in seeds:
        ref, cuts, _ = H.fit(x, y, fold, strata, "lexical", seed)
        soft = None if hard else teacher_targets(x, y, fold, strata, seed)
        wire, bands, oof = fit_wire(field, parents, y, fold, strata, seed, soft)
        pairs.append((encode_wire(wire, bands), encode_reference(ref, cuts)))
        stats.append(
            {
                "seed": seed,
                "wire_cut": bands[0],
                "profile_cut": cuts[1],
                "wire_oof_hits": [
                    int(((y[parents] == k) & (oof >= bands[0])).sum()) for k in (1, 0)
                ],
            }
        )
    return bundle(pairs), stats


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("payload", "parents", "http", "fields", "output"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--seeds", type=int, nargs="+", default=[86, 464, 802, 71, 12])
    parser.add_argument("--hard", action="store_true")
    args = parser.parse_args()
    data = H.read_rows(args.payload, args.parents, with_digests=True)
    _, y, fold, _, digests = data
    fields = read_fields(args.http, args.fields, digests, fold)
    with threadpool_limits(limits=1):
        blob, stats = train(data, fields, args.seeds, args.hard)
    with args.output.open("xb") as file:
        file.write(blob)
    ids = fields[1]
    print(
        json.dumps(
            {
                "schema": "SVFRNK01",
                "numpy": np.__version__,
                "sklearn": H.sklearn.__version__,
                "lightgbm": lgb.__version__,
                "sha256": hashlib.sha256(blob).hexdigest(),
                "hard": args.hard,
                "pairs": stats,
                "fit": int((fold >= 0).sum()),
                "calibration": int((fold < 0).sum()),
                "field_parents": len(np.unique(ids)),
                "field_fit": len(ids),
                "field_positive": int(y[ids].sum()),
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
