"""Fit SVSEMR01 on private SVSG0001 observations, using one vote per parent.

    secvec-structure -mode grams < approved.frames > approved.bin
    python3 train_semantic_rank.py approved.bin approved.jsonl out.svsr

Use the train_view_rank.py manifest plus the explicit reviewed training
contract of training_cohorts.py. Supply content_type on fit rows. "rules"
identifies benign rule and regular expression syntax for the auxiliary
contrast task. Other types, including "unknown", do not train that head.
All attack parents are its counterexamples. Each benign reference needs
sample_id, partition="calibration", label="benign", training_eligible=false
and supervision="reviewed" or "reference" for an approved reference panel.
Never pass candidate or evaluation records.
Verify byte equivalence of any siblings and upstream group isolation before
export. Matching observations are an extra check, not a proof of equivalence.

The model combines three independent structure fits with a sparse lexical
projection and a tree using train-fold-only bit selection. Only originals
train the models. Variants inform the maximum per calibration parent, never
the mass of a training parent. Optional family and source balancing changes
the losses inside each fit fold. Bit selection, held-out scaling and cuts
use the original parent distribution. Standardized margins are ranking features.
They do not estimate deployment probabilities. Requires NumPy, LightGBM,
SciPy and scikit-learn. All exports and fitted artifacts are private.
"""

import argparse
import hashlib
import json
import struct
from pathlib import Path

import lightgbm as lgb
import numpy as np
from scipy.sparse import csr_matrix
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import normalize
from threadpoolctl import threadpool_limits

import train_field_rank as field
import train_view_rank as view
import training_cohorts as cohorts

MAGIC = b"SVSEMR01"
SELECT = 192
WIDTH = 384
GRAMS = 4096
LANG = view.LANGUAGE


def read_inputs(path, manifest, *, parents=None):
    records = []
    rows, parent, y, fold, _, _ = view.read_rows(
        path, manifest, grams=True, records=records
    )
    fit, identities, types = [], set(), {}
    expression = np.zeros(len(rows), bool)
    for i, item in enumerate(records):
        sid = item.get("sample_id")
        if not isinstance(sid, str) or not sid.strip() or sid in identities:
            raise ValueError("invalid or duplicate sample ID")
        identities.add(sid)
        if item.get("label") != ("attack" if y[i] else "benign"):
            raise ValueError("inconsistent training label")
        if fold[i] < 0:
            if (
                item.get("partition") != "calibration"
                or item.get("training_eligible") is not False
                or item.get("supervision") not in ("reviewed", "reference")
                or item.get("fold") is not None
            ):
                raise ValueError("expected a disjoint benign reference")
            continue
        kind = item.get("content_type")
        if (
            not isinstance(kind, str)
            or not kind.strip()
            or types.setdefault(parent[i], kind) != kind
        ):
            raise ValueError("missing or inconsistent content type")
        fit.append(item)
        expression[i] = kind == "rules" and not y[i]
    _, authorization = cohorts.plan(fit, balance="parent")
    original = parent == np.arange(len(parent))
    train = np.flatnonzero((fold >= 0) & original)
    if len(np.unique(fold[train])) < 2 or not np.any(fold < 0):
        raise ValueError("require grouped fit folds and benign references")
    ready = (
        (fold < 0)
        & (rows["meta"][:, 2] & 2 == 0)
        & (rows["candidates"] & ~rows["complete"] == 0)
    )
    a, mode = np.nonzero(
        ready[:, None] & (rows["candidates"][:, None] >> np.arange(7) & 1 != 0)
    )
    base = np.flatnonzero((fold < 0) & original)
    ref = np.r_[base, a]
    modes = np.r_[np.zeros(len(base), int), mode]
    i = np.r_[train, ref]
    k = np.r_[np.zeros(len(train), int), modes]
    x = rows["views"]["x"][i[:, None], k[:, None], LANG]
    bits = rows["grams"][i, k]
    if parents is not None:
        parents.extend(records[j] for j in train)
    return (
        np.ascontiguousarray(x),
        bits,
        y[train],
        expression[train],
        fold[train],
        parent[ref],
    ), authorization


def weights(y, mass):
    n = len(y)
    p = int(np.count_nonzero(y))
    if p == 0 or p == n:
        raise ValueError("missing class in a training fold")
    return np.where(y, mass * n / p, (1 - mass) * n / (n - p))


def params(seed, small=False):
    return {
        "objective": "binary",
        "num_leaves": 13 if small else 31,
        "max_depth": 5 if small else 7,
        "min_data_in_leaf": 7,
        "max_bin": 96,
        "learning_rate": 0.115 if small else 0.08,
        "feature_fraction_bynode": 0.9,
        "lambda_l2": 0.8,
        "num_threads": 1,
        "force_col_wise": True,
        "deterministic": True,
        "seed": seed,
        "verbosity": -1,
    }


def tree(x, y, w, seed, small=False):
    return lgb.train(
        params(seed, small),
        lgb.Dataset(x, label=y.astype("i1"), weight=w),
        num_boost_round=64 if small else 160,
    )


def select_bits(bits, y):
    # Called separately inside every training fold.
    col = np.unpackbits(bits, axis=1, bitorder="little")
    positive = y != 0
    p = col[positive].mean(axis=0)
    n = col[~positive].mean(axis=0)
    avg = (p + n) * 0.5
    rank = np.abs(p - n) / np.sqrt(0.003 + avg * (1 - avg))
    return np.sort(np.argsort(-rank, kind="stable")[:SELECT])


def augmented(x, bits, columns):
    extra = bits[:, columns >> 3] >> (columns & 7).astype("u1") & 1
    return np.ascontiguousarray(np.c_[x, extra], dtype="f4")


def sparse(bits):
    a = csr_matrix(np.unpackbits(bits, axis=1, bitorder="little"), dtype="f8")
    return normalize(a, axis=1, norm="l2") * 5


def scaling(score, y):
    lr = LogisticRegression(C=0.1, solver="lbfgs", tol=1e-9, class_weight="balanced")
    lr.fit(score[:, None], y)
    scale, bias = float(lr.coef_[0, 0]), float(lr.intercept_[0])
    if scale <= 0:
        raise ValueError("inverted or uninformative held-out ranking")
    return scale, bias


def block64(values):
    a = np.asarray(values, dtype="<f8")
    if not np.isfinite(a).all() or np.max(np.abs(a)) > 1e6:
        raise ValueError("unrepresentable model parameter")
    return a.tobytes()


def forest(model, magic, width=WIDTH, columns=LANG):
    blob = field.encode_booster(model, (0, 0, 0), magic, width, columns)
    return struct.pack("<I", len(blob)) + blob


def cut(negative, ppm):
    # Reject the whole tied block that crosses the budget.
    k = len(negative) * ppm // 1_000_000 + 1
    return float(np.nextafter(np.partition(negative, -k)[-k], np.inf))


def floor(positive, loss_percent):
    return float(np.sort(positive)[len(positive) * loss_percent // 100])


def fold_weights(parents, indices, balance, power, mass):
    # No parent counts from the held fold may influence the fit. Only
    # originals are scored, including for the smaller expression contrast.
    w, _ = cohorts.plan(
        (parents[i] for i in indices), balance=balance, power=power, attack_mass=mass
    )
    return np.asarray(w, dtype="f8")


def train(data, seeds, *, parents=None, balance="parent", power=0.5):
    if (
        len(seeds) != 3
        or len(set(seeds)) != 3
        or any(not 0 <= k < 2**31 for k in seeds)
    ):
        raise ValueError("supply three distinct nonnegative int32 seeds")
    x, bits, y, expression, fold, ref = data
    n = len(y)
    if balance not in cohorts.BALANCE or not 0 <= power <= 1:
        raise ValueError("invalid weighting")
    if balance != "parent" and parents is None:
        raise ValueError("balancing requires training parents")
    if parents is not None:
        _, audit = cohorts.plan(parents, balance=balance, power=power)
        if (
            len(parents) != n
            or audit["parents"] != n
            or any(
                r["fold"] != fold[i] or (r["label"] == "attack") != bool(y[i])
                for i, r in enumerate(parents)
            )
        ):
            raise ValueError("inconsistent training parents")
    if len(x) != n + len(ref) or not len(ref) or bits.shape != (len(x), GRAMS // 8):
        raise ValueError("inconsistent observation count")
    raw = np.full((len(x), 5), np.nan)
    context = np.full((n, 3), np.nan)
    # The last pass only fits the final export and predicts disjoint references.
    for held in [*np.unique(fold), -1]:
        fit = np.flatnonzero(fold != held)
        test = np.flatnonzero(fold == held)
        group = fit[expression[fit] | (y[fit] != 0)]
        labels = expression[group]
        if balance == "parent":
            w = weights(y[fit], 0.2)
            contrast = weights(labels, 0.25)
        else:
            w = fold_weights(parents, fit, balance, power, 0.2)
            # Expression positives are benign. Keep their share at 25%.
            contrast = fold_weights(parents, group, balance, power, 0.75)
        heads = [tree(x[fit], y[fit], w, s) for s in seeds]
        rules = [tree(x[group], labels, contrast, s, small=True) for s in seeds]
        columns = select_bits(bits[fit], y[fit])
        mixed = tree(augmented(x[fit], bits[fit], columns), y[fit], w, seeds[0])
        linear = LogisticRegression(
            C=1.2, solver="liblinear", max_iter=300, tol=1e-5, random_state=seeds[0]
        )
        linear.fit(sparse(bits[fit]), y[fit], sample_weight=w)
        if held >= 0:
            for j, model in enumerate(rules):
                context[test, j] = model.predict(x[test], raw_score=True, num_threads=1)
        else:
            test = np.arange(n, len(x))
        for i in range(0, len(test), 4096):
            take = test[i : i + 4096]
            for j, model in enumerate(heads):
                raw[take, j] = model.predict(x[take], raw_score=True, num_threads=1)
            raw[take, 3] = mixed.predict(
                augmented(x[take], bits[take], columns), raw_score=True, num_threads=1
            )
            raw[take, 4] = linear.decision_function(sparse(bits[take]))
    if not np.isfinite(raw).all() or not np.isfinite(context).all():
        raise ValueError("non-finite prediction")
    factors = np.array([scaling(a[:n], y) for a in raw.T])
    z = np.clip(raw * factors[:, 0] + factors[:, 1], -18, 18)
    structure = z[:, :3].mean(axis=1)
    joint = z[:, [3, 0, 4]].mean(axis=1)
    pos = np.flatnonzero(y)
    _, background = view.peak(ref, structure[n:])
    cuts = {
        "raw_support": floor(structure[pos], 5),
        "raw_confirmation": cut(background, 1000),
        "view_support": floor(joint[pos], 1),
        "view_confirmation": cut(background, 2500),
        "expression": float(
            np.nextafter(
                np.quantile(context[pos].mean(axis=1), 0.97, method="higher"), np.inf
            )
        ),
    }
    if cuts["raw_support"] >= cuts["raw_confirmation"]:
        raise ValueError("overlapping structure cuts")
    data = bytearray(MAGIC + struct.pack("<I", len(seeds)))
    data.extend(block64(list(cuts.values())))
    data.extend(block64(factors))
    for model in heads:
        data.extend(forest(model, b"SVSEST01"))
    for model in rules:
        data.extend(forest(model, b"SVSEXP01"))
    data.extend(columns.astype("<u2").tobytes())
    data.extend(
        forest(mixed, b"SVSEMIX1", WIDTH + SELECT, np.r_[LANG, WIDTH : WIDTH + SELECT])
    )
    data.extend(block64(linear.intercept_))
    data.extend(block64(linear.coef_))
    blob = field.seal(data)
    if len(blob) > 4 << 20:
        raise ValueError("model exceeds decoder budget")
    return blob, {
        "fit_parents": n,
        "attacks": len(pos),
        "expressions": int(expression.sum()),
        "reference_parents": len(background),
        "calibration_readings": len(ref),
        "folds": len(np.unique(fold)),
        "balance": balance,
        "power": power,
        "seeds": seeds,
        "cuts": cuts,
        "order": "structure replicas, joint tree, linear sketch",
        "factors": factors.tolist(),
        "ranking_only": True,
    }


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("observations", type=Path)
    p.add_argument("manifest", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--seeds", type=int, nargs=3, default=[86, 12, 464])
    p.add_argument("--balance", choices=cohorts.BALANCE, default="parent")
    p.add_argument(
        "--power",
        type=float,
        default=0.5,
        help="0 equal groups, 1 natural parent frequencies",
    )
    args = p.parse_args(argv)
    with threadpool_limits(limits=1):
        parents = []
        data, counts = read_inputs(args.observations, args.manifest, parents=parents)
        model, stats = train(
            data, args.seeds, parents=parents, balance=args.balance, power=args.power
        )
    with args.output.open("xb") as out:
        out.write(model)
    print(
        json.dumps(
            {
                "magic": MAGIC.decode(),
                "sha256": hashlib.sha256(model).hexdigest(),
                "lightgbm": lgb.__version__,
                "numpy": np.__version__,
                "authorization": counts,
                **stats,
            },
            sort_keys=True,
            allow_nan=False,
        )
    )


if __name__ == "__main__":
    main()
