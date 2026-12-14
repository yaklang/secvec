"""Learn a ranking for alternative whole-value interpretations.

Export SVSI0001 with secvec-structure -mode interpretations. Each private
JSONL row follows train_rank.py and adds parent (the original SHA-256)
and encoding (integer FieldEncoding, zero on originals). Supply only
verified reversible siblings of a single-segment parent. The caller must
verify exact bytes, lineage and group isolation before export. Matching
vectors cannot prove equality of bytes. Calibration renderings have null
encoding since all admissible readings enter the calibration envelope.

    python3 train_view_rank.py observations.bin fit.jsonl out.svvr --preset roles

Weak support and promotion cuts are independent. The first uses the
weakest cross-fitted view of each positive. The upper cuts use disjoint
benign calibration parents and cross-fitted benign parents. They describe
the supplied data and imply no guarantee on a new application.
"""

import argparse
import hashlib
import json
import math
import struct
from pathlib import Path

import lightgbm as lgb
import numpy as np
from threadpoolctl import threadpool_limits

import train_field_rank as field
import train_joint_rank as joint
import train_role_rank as role
import training_cohorts as cohorts

VIEW = np.dtype(
    [
        ("bytes", "<u4"),
        ("status", "<u4"),
        ("changes", "<u4"),
        ("mapped", "<u4"),
        ("error", "<i4"),
        ("x", "<f4", 384),
    ]
)
ROW = np.dtype(
    [
        ("meta", "<u4", 8),
        ("digest", "V32"),
        ("candidates", "<u4"),
        ("terminal", "<u4"),
        ("complete", "<u4"),
        ("lex", "<f4", 128),
        ("views", VIEW, 7),
    ]
)
GRAM_ROW = np.dtype(ROW.descr + [("grams", "u1", (7, 512))])
WIDTH = 88 + 2 * 384
PROFILE = np.r_[0:44, 48:96]
BLOCK = np.r_[0:24, 48:96]
ROLES = np.r_[196:228, 228:260, 279:311]
LANGUAGE = np.r_[PROFILE, 96:192, ROLES]
LEX = np.arange(88)
VALUE, RAW = 88, 88 + 384
PRESETS = {
    "wire": np.r_[LEX, RAW + PROFILE],
    "profile": np.r_[LEX, VALUE + PROFILE],
    "independent": np.r_[RAW + PROFILE, VALUE + PROFILE],
    "structure": np.r_[VALUE + PROFILE, VALUE + ROLES, RAW + PROFILE],
    "basic": np.r_[LEX, VALUE + PROFILE, RAW + BLOCK],
    "roles": np.r_[LEX, VALUE + PROFILE, VALUE + ROLES, RAW + BLOCK],
    "both": np.r_[LEX, VALUE + PROFILE, VALUE + ROLES, RAW + PROFILE, RAW + ROLES],
    "dual": np.r_[LEX, VALUE + LANGUAGE, RAW + LANGUAGE],
}


def check_observations(rows):
    # Validate flags independently of feature selection, including observations
    # that will never participate in training. Limit the temporary arrays.
    bits = 1 << np.arange(7)
    for start in range(0, len(rows), 1024):
        block = rows[start : start + 1024]
        v = block["views"]
        x = v["x"]
        declared = block["complete"][:, None] & bits != 0
        candidates = block["candidates"][:, None] & bits != 0
        if (
            not np.isfinite(x).all()
            or not np.isfinite(block["lex"]).all()
            or (v["status"] > 255).any()
            or (v["error"] < -1).any()
            or (v["mapped"] > v["bytes"]).any()
            or (x[:, :, 44] != 1).any()
            or (x[:, :, 47] != 1).any()
            or not np.isin(x[:, :, 45:47], (0, 1)).all()
            or (candidates & ((v["error"] != -1) | (x[:, :, 45] == 0))).any()
            or (
                declared
                & (
                    (v["error"] != -1)
                    | (v["mapped"] != v["bytes"])
                    | (v["status"] & 240 != 0)
                    | (x[:, :, 45] == 0)
                    | (x[:, :, 46] == 0)
                )
            ).any()
        ):
            raise ValueError("invalid or inconsistent view coverage")


def read_rows(path, manifest, *, grams=False, records=None):
    dtype = GRAM_ROW if grams else ROW
    magic = b"SVSG0001" if grams else b"SVSI0001"
    with path.open("rb") as f:
        size = path.stat().st_size - 8
        if f.read(8) != magic or size <= 0 or size % dtype.itemsize:
            raise ValueError(f"expected a nonempty {magic.decode()} export")
    rows = np.memmap(path, dtype=dtype, offset=8, mode="r")
    check_observations(rows)
    ids = set()
    digests, groups, originals, assignments = {}, {}, {}, []
    with manifest.open(encoding="utf-8") as stream:
        for i, (row, line) in enumerate(zip(rows, stream, strict=True)):
            item = json.loads(line, object_pairs_hook=cohorts._unique)
            cohorts.require(isinstance(item, dict), "invalid manifest record")
            h = row["digest"].tobytes().hex()
            rid, n, flags, count, observed, limited, retained, index = map(
                int, row["meta"]
            )
            complete, mask, terminal = map(
                int, (row["complete"], row["candidates"], row["terminal"])
            )
            if (
                type(item["id"]) is not int
                or item["id"] != rid
                or rid in ids
                or item["sha256"] != h
                or h in digests
            ):
                raise ValueError("mismatched or duplicate observation")
            ids.add(rid)
            digests[h] = i
            # Base64 and nested percent replace their intermediate percent
            # reading. Form and nested percent require a valid first pass.
            expected = mask & ~2 if mask & ((1 << 4) | (1 << 5)) else mask
            if (
                not n
                or flags > 2
                or count != 1
                or retained != 1
                or index
                or observed != 7
                or not complete & 1
                or complete >= 128
                or limited != 7 - complete.bit_count()
                or mask & ~126
                or (mask & ((1 << 2) | (1 << 5)) and not mask & 2)
                or terminal != expected
                or row["views"][0]["bytes"] != n
            ):
                raise ValueError("expected a single complete original segment")
            y, group, parent, enc = (
                item[k] for k in ("y", "group", "parent", "encoding")
            )
            if (
                type(y) is not int
                or y not in (0, 1)
                or not isinstance(group, str)
                or not group
                or not isinstance(parent, str)
            ):
                raise ValueError("invalid truth or lineage")
            if item["role"] == "fit":
                fold, stratum = item["fold"], item["stratum"]
                if (
                    type(fold) is not int
                    or not 0 <= fold < 64
                    or not isinstance(stratum, str)
                    or not stratum
                ):
                    raise ValueError("invalid fit assignment")
            elif item["role"] == "calibrate" and y == 0:
                fold, stratum = -1, ""
            else:
                raise ValueError("only fit and disjoint benign calibration allowed")
            if groups.setdefault(group, fold) != fold:
                raise ValueError("component crosses partitions")
            if h == parent:
                if type(enc) is not int or enc != 0:
                    raise ValueError("original requires identity")
                originals[h] = i
            elif fold >= 0:
                if (
                    type(enc) is not int
                    or not 1 <= enc <= 6
                    or not (mask & complete & (1 << enc))
                ):
                    raise ValueError("unavailable supervised rendering")
            elif enc is not None or not mask or mask & ~complete or flags & 2:
                raise ValueError("invalid calibration rendering")
            assignments.append((parent, y, fold, stratum, group, enc))
            if records is not None:
                records.append(item)
    owners, labels, blocks, strata, modes = [], [], [], [], []
    for i, (parent, y, fold, stratum, group, enc) in enumerate(assignments):
        pid = originals.get(parent)
        if pid is None or assignments[i][:5] != assignments[pid][:5]:
            raise ValueError("missing parent or inconsistent sibling")
        if enc:
            view = rows["views"][i, enc]
            ref = rows["views"][pid, 0]
            if view["bytes"] != ref["bytes"] or not np.array_equal(view["x"], ref["x"]):
                raise ValueError("decoded view differs from parent")
            if grams and not np.array_equal(
                rows["grams"][i, enc], rows["grams"][pid, 0]
            ):
                raise ValueError("decoded sketch differs from parent")
        owners.append(pid)
        labels.append(y)
        blocks.append(fold)
        strata.append(stratum)
        modes.append(enc or 0)
    return (rows, *map(np.asarray, (owners, labels, blocks, strata, modes)))


def project(rows, indices, modes, columns):
    x = np.empty((len(indices), len(columns)), "f4")
    for low, high, values, view in (
        (0, VALUE, rows["lex"], None),
        (VALUE, RAW, rows["views"]["x"], modes),
        (RAW, WIDTH, rows["views"]["x"], 0),
    ):
        select = (columns >= low) & (columns < high)
        cols = columns[select] - low
        if view is None:
            x[:, select] = values[indices[:, None], cols]
        else:
            x[:, select] = values[
                indices[:, None], np.asarray(view).reshape(-1, 1), cols
            ]
    if not np.isfinite(x).all():
        raise ValueError("non-finite observation")
    return x


def design(data, preset):
    rows, parent, y, fold, strata, modes = data
    train = np.flatnonzero(fold >= 0)
    originals = parent == np.arange(len(y))
    hold = fold < 0
    if (
        len(np.unique(fold[train])) < 2
        or not hold.any()
        or not np.any(~originals[train])
    ):
        raise ValueError("need multiple fit folds, siblings and benign calibration")
    # Score originals and all fully covered candidate readings on held-out
    # benign inputs. A parent with many renderings contributes one maximum.
    ready = (
        hold
        & (rows["meta"][:, 2] & 2 == 0)
        & (rows["candidates"] & ~rows["complete"] == 0)
    )
    i, encoding = np.nonzero(
        ready[:, None] & (rows["candidates"][:, None] >> np.arange(7) & 1 != 0)
    )
    base = np.flatnonzero(hold & originals)
    cal = np.r_[base, i]
    cols = PRESETS[preset]
    x = project(rows, train, modes[train], cols)
    ref = project(rows, cal, np.r_[np.zeros(len(base), int), encoding], cols)
    return x, ref, parent[train], parent[cal], originals[train], y, fold[train], strata


def peak(parent, values, minimum=False):
    ids, index = np.unique(parent, return_inverse=True)
    v = np.full(len(ids), np.inf if minimum else -np.inf)
    (np.minimum if minimum else np.maximum).at(v, index, values)
    return ids, v


def fit(inputs, seed, large):
    x, ref, parent, cal, original, y, fold, strata = inputs
    margins = np.full(len(x), np.nan)
    for block in [*np.unique(fold), -1]:
        take = fold != block
        weights = joint.parent_weights(parent[take], original[take], y, strata)
        sample = lgb.Dataset(
            x[take], label=y[parent[take]].astype("f8"), weight=weights
        )
        model = lgb.train(
            role.parameters(seed, large), sample, num_boost_round=160 if large else 64
        )
        if block >= 0:
            margins[~take] = model.predict(x[~take], raw_score=True, num_threads=1)
    background = model.predict(ref, raw_score=True, num_threads=1)
    if not np.isfinite(margins).all() or not np.isfinite(background).all():
        raise ValueError("non-finite model output")
    ids, low = peak(parent, margins, True)
    _, high = peak(parent, margins)
    _, held = peak(cal, background)
    pos = np.sort(low[y[ids] == 1])
    neg = np.sort(high[y[ids] == 0])[::-1]
    weak = float(pos[len(pos) // 100])
    decision = max(weak, math.nextafter(float(held.max()), math.inf))
    strict = max(decision, math.nextafter(float(neg[len(neg) // 1000]), math.inf))
    return (
        model,
        (weak, decision, strict),
        {
            "fit_parents": len(ids),
            "positives": len(pos),
            "calibration_parents": len(held),
            "below_support": int((pos < weak).sum()),
            "above_strict": int((neg >= strict).sum()),
        },
    )


def train(data, preset, seeds, large):
    if (
        len(seeds) not in (1, 3, 5)
        or len(set(seeds)) != len(seeds)
        or any(type(s) is not int or not 0 <= s <= 2**31 - 1 for s in seeds)
    ):
        raise ValueError("expected 1, 3 or 5 distinct seeds")
    inputs = design(data, preset)
    body = bytearray(struct.pack("<8sI", b"SVVRNK01", len(seeds)))
    stats = []
    for seed in seeds:
        booster, cuts, counts = fit(inputs, seed, large)
        forest = field.encode_booster(
            booster, cuts, b"SVVROL01", WIDTH, PRESETS[preset]
        )
        body.extend(struct.pack("<I", len(forest)))
        body.extend(forest)
        stats.append(dict(seed=seed, cuts=cuts, **counts))
    return field.seal(body), stats


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("observations", type=Path)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--preset", choices=sorted(PRESETS), default="roles")
    parser.add_argument("--seeds", nargs="+", type=int, default=[12, 71, 86, 464, 802])
    parser.add_argument("--large", action="store_true")
    args = parser.parse_args()
    with threadpool_limits(limits=1):
        data = read_rows(args.observations, args.manifest)
        blob, stats = train(data, args.preset, args.seeds, args.large)
    args.output.write_bytes(blob)
    print(
        json.dumps(
            {
                "magic": "SVVRNK01",
                "sha256": hashlib.sha256(blob).hexdigest(),
                "preset": args.preset,
                "large": args.large,
                "lightgbm": lgb.__version__,
                "numpy": np.__version__,
                "replicas": stats,
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
