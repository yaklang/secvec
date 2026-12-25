"""Train the 104d Stateful Secondary Analysis cluster model.

Usage:
    python3 cmd/secvec-cluster-train/fit.py <data_dir> <output_svhf_path> \
        [--report <report_json_path>] [--golden <golden_bin_path>]

The data directory must contain schema.json and clusters.bin (432-byte rows)
written by cmd/secvec-cluster-train. Split values are 0=train, 1=cal,
2=val and 3=counterfactual OOD.
"""

import argparse
import hashlib
import json
import math
import os
import struct
import sys
from collections import Counter
from pathlib import Path

os.environ["OMP_NUM_THREADS"] = "1"
os.environ["OPENBLAS_NUM_THREADS"] = "1"

import numpy as np
import sklearn
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import average_precision_score, roc_auc_score

WIDTH = 104
ACTIVE = 99
ROW = np.dtype(
    [
        ("split", "u1"),
        ("label", "u1"),
        ("family", "u1"),
        ("flags", "u1"),
        ("count", "<u4"),
        ("group_id", "<u8"),
        ("x", "<f4", WIDTH),
    ]
)
assert ROW.itemsize == 432

STAGE1_TREES = 88
STAGE2_TREES = 24
FAMILIES = range(1, 8)
GOLDEN_BYTES = 440


def fail(message):
    raise SystemExit("secvec-cluster-train/fit.py: " + message)


def node_count(model):
    return [len(tree.nodes) for (tree,) in model._predictors]


def feature_split_counts(model):
    counts = Counter()
    total = 0
    for (tree,) in model._predictors:
        for node in tree.nodes:
            if node["is_leaf"]:
                continue
            idx = int(node["feature_idx"])
            counts[idx] += 1
            total += 1
    return counts, total


def forest_stats(model, dim_names):
    sizes = node_count(model)
    counts, total_splits = feature_split_counts(model)
    n_trees = len(sizes)
    total_nodes = int(sum(sizes))
    max_nodes = int(max(sizes)) if sizes else 0
    branchless = (
        n_trees > 0
        and n_trees % 8 == 0
        and total_nodes >= 12 * n_trees
        and max_nodes <= 63
    )
    top = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:12]
    return {
        "n_trees": n_trees,
        "total_nodes": total_nodes,
        "max_nodes": max_nodes,
        "min_nodes": int(min(sizes)) if sizes else 0,
        "avg_nodes": float(total_nodes) / max(1, n_trees),
        "branchless_ready": bool(branchless),
        "total_splits": int(total_splits),
        "top_features": [
            {"index": int(idx), "name": dim_names[idx], "splits": int(cnt)}
            for idx, cnt in top
        ],
        "feature_splits": {
            dim_names[int(idx)]: int(cnt) for idx, cnt in sorted(counts.items())
        },
    }, counts


def pack_forest(magic, model, cuts):
    if len(model._predictors) != int(model.n_iter_):
        fail(f"{magic}: predictor count differs from n_iter_")
    weak, decision, high = (float(v) for v in cuts)
    if not (np.isfinite(weak) and np.isfinite(decision) and np.isfinite(high)):
        fail(f"{magic}: non-finite thresholds")
    if weak > decision or decision > high:
        fail(f"{magic}: unordered thresholds {(weak, decision, high)}")
    buf = bytearray(
        struct.pack(
            "<8sHHdddd",
            magic,
            WIDTH,
            int(model.n_iter_),
            float(model._baseline_prediction.item()),
            weak,
            decision,
            high,
        )
    )
    for (tree,) in model._predictors:
        if len(tree.nodes) > 255:
            fail(f"{magic}: too many nodes in one tree: {len(tree.nodes)}")
        buf.append(len(tree.nodes))
        for node in tree.nodes:
            if node["is_categorical"]:
                fail(f"{magic}: categorical split emitted by fitter")
            if node["is_leaf"]:
                feature, left, right, value = 255, 0, 0, float(node["value"])
            else:
                feature = int(node["feature_idx"])
                if not (0 <= feature < WIDTH):
                    fail(f"{magic}: feature index {feature} out of range")
                left, right = int(node["left"]), int(node["right"])
                value = float(node["num_threshold"])
            buf.extend(struct.pack("<BBBd", feature, left, right, value))
    return bytes(buf) + hashlib.sha256(buf).digest()


def score_metrics(y, margin, cuts):
    y = np.asarray(y)
    margin = np.asarray(margin)
    neg = y == 0
    pos = y == 1
    out = {
        "n": int(len(y)),
        "positives": int(pos.sum()),
        "negatives": int(neg.sum()),
        "auroc": float(roc_auc_score(y, margin)) if len(np.unique(y)) == 2 else None,
        "pr_auc": float(average_precision_score(y, margin)) if len(np.unique(y)) == 2 else None,
    }
    for name, cut in (("review", cuts[1]), ("block", cuts[2])):
        tp = int((pos & (margin >= cut)).sum())
        fp = int((neg & (margin >= cut)).sum())
        out[name] = {
            "threshold": float(cut),
            "tp": tp,
            "fp": fp,
            "tpr": tp / max(1, int(pos.sum())),
            "fpr": fp / max(1, int(neg.sum())),
        }
    return out


def benign_resolution_metrics(rows, margin, cut_benign):
    label = rows["label"]
    flags = rows["flags"]
    family = rows["family"]
    neg = label == 0
    pos = label == 1
    may = (flags & 1) != 0
    eligible = neg & may
    resolved = margin <= cut_benign
    resolved_eligible = eligible & resolved
    diluted = pos & (family == 7)
    return {
        "threshold": float(cut_benign),
        "eligible_benign": int(eligible.sum()),
        "resolved_eligible_benign": int(resolved_eligible.sum()),
        "benign_resolution_rate": (
            float(resolved_eligible.sum() / eligible.sum()) if eligible.any() else None
        ),
        "all_benign_resolved": int((neg & resolved).sum()),
        "attack_exemptions_all": int((pos & resolved).sum()),
        "attack_exemptions_may_resolve": int((pos & may & resolved).sum()),
        "diluted_family7": {"n": int(diluted.sum())},
    }


def validate_schema_and_rows(rows, schema):
    if len(rows) == 0:
        fail("clusters.bin is empty")
    if np.any(rows["split"] > 3):
        fail("invalid split value (expected 0..3)")
    if np.any(rows["label"] > 1):
        fail("invalid label value")
    if np.any(rows["family"] > 7):
        fail("invalid family value")
    if np.any((rows["label"] == 0) & (rows["family"] != 0)):
        fail("benign rows must carry family=0")
    if np.any((rows["label"] == 1) & ((rows["family"] < 1) | (rows["family"] > 7))):
        fail("attack rows must carry family 1..7")
    if np.any(rows["group_id"] == 0):
        fail("scenario group_id must be non-zero")
    dims = schema.get("dims")
    if not isinstance(dims, list) or len(dims) != WIDTH:
        fail(f"schema.json must contain exactly {WIDTH} dims")
    monotonic_cst = []
    for i, dim in enumerate(dims):
        if int(dim.get("Index", i)) != i:
            fail(f"schema dims[{i}] has wrong Index")
        monotonic_cst.append(int(dim["Monotonic"]))
    return monotonic_cst


def validate_part_features(part, name):
    if not np.isfinite(part["x"]).all():
        fail(f"non-finite feature value in {name}")
    if np.any(part["x"][:, ACTIVE:] != 0):
        fail(f"{name}: reserved alignment padding coordinates [99..103] must stay zero")


def validate_part_labels(part, name):
    labels = np.bincount(part["label"], minlength=2).tolist()
    if min(labels) < 1:
        fail(f"{name} lacks both labels: counts={labels}")
    fams = sorted(set(int(f) for f in part["family"][part["label"] == 1]))
    if fams != list(FAMILIES):
        fail(f"{name} lacks all 7 threat families: present={fams}")


def feature_key_set(part):
    return {part["x"][i, :ACTIVE].tobytes() for i in range(len(part))}


def check_train_cal_disjoint(train, cal):
    g_train = set(train["group_id"].tolist())
    g_cal = set(cal["group_id"].tolist())
    overlap = g_train & g_cal
    if overlap:
        fail(f"group_id sets overlap between split 0 and split 1: {len(overlap)} groups")
    keys_train = feature_key_set(train)
    keys_cal = feature_key_set(cal)
    leaked = keys_train & keys_cal
    if leaked:
        fail(f"cross-split exact feature overlap between split 0 and split 1: {len(leaked)} vectors")


def check_holdout_disjoint(train, cal, val, cf):
    for name, part in (("val split 2", val), ("cf_ood split 3", cf)):
        if not np.isfinite(part["x"]).all():
            fail(f"non-finite feature value in {name}")
        if np.any(part["x"][:, ACTIVE:] != 0):
            fail(f"{name}: reserved alignment padding coordinates [99..103] must stay zero")
        validate_part_labels(part, name)
    holdout = np.concatenate([val, cf]) if len(val) and len(cf) else (val if len(val) else cf)
    train_groups = set(train["group_id"].tolist())
    cal_groups = set(cal["group_id"].tolist())
    hold_groups = set(holdout["group_id"].tolist())
    if train_groups & cal_groups:
        fail("group leakage between split 0 and split 1")
    if train_groups & hold_groups:
        fail(f"group leakage between train and holdout_eval: {len(train_groups & hold_groups)} groups")
    if cal_groups & hold_groups:
        fail(f"group leakage between cal and holdout_eval: {len(cal_groups & hold_groups)} groups")
    # Require exact feature vector disjointness across train/cal and holdout_eval.
    base_keys = feature_key_set(train) | feature_key_set(cal)
    hold_keys = feature_key_set(holdout)
    overlap = base_keys & hold_keys
    if overlap:
        fail(f"cross-split exact feature overlap with holdout_eval: {len(overlap)} vectors")
    val_groups = set(val["group_id"].tolist())
    cf_groups = set(cf["group_id"].tolist())
    if val_groups & cf_groups:
        fail(f"group leakage between split 2 and split 3: {len(val_groups & cf_groups)} groups")
    vk = feature_key_set(val)
    ck = feature_key_set(cf)
    if vk & ck:
        fail(f"cross-split exact feature overlap between split 2 and split 3: {len(vk & ck)} vectors")


def calibrate_stage1(cal, margins):
    pos_mask = cal["label"] == 1
    neg_mask = cal["label"] == 0
    pos = margins[pos_mask]
    neg = margins[neg_mask]
    if len(pos) == 0 or len(neg) == 0:
        fail("calibration needs both positive and negative rows")
    pos_may = margins[pos_mask & ((cal["flags"] & 1) != 0)]
    pos_all_min = float(pos.min())
    neg_max = float(neg.max())

    cut_block = max(2.5, float(np.nextafter(neg_max, np.inf)) + 1.0)
    if int((neg >= cut_block).sum()) != 0:
        fail("cutBlock has false blocks on calibration negatives")

    upper = min(
        -0.5,
        float(np.percentile(pos, 0.5)) - 0.25,
        pos_all_min - 0.20,
    )
    if len(pos_may) > 0:
        upper = min(upper, float(pos_may.min()) - 0.25)
    upper -= 1e-6

    preferred = min(-0.8, pos_all_min - 0.20)
    preferred = min(preferred, upper)
    eligible = (cal["label"] == 0) & ((cal["flags"] & 1) != 0)
    if eligible.any():
        resolution = float((margins[eligible] <= preferred).mean())
    else:
        resolution = 1.0
    if resolution >= 0.40:
        cut_benign = preferred
    else:
        attack_guard = pos_all_min
        if len(pos_may) > 0:
            attack_guard = min(attack_guard, float(pos_may.min()))
        order_guard = cut_block - 0.5
        safe_ceiling = min(attack_guard, order_guard)
        cut_benign = float(np.nextafter(safe_ceiling, -np.inf))

    if int((pos <= cut_benign).sum()) != 0:
        fail("cutBenign sanctions a calibration attack")
    if len(pos_may) > 0 and int((pos_may <= cut_benign).sum()) != 0:
        fail("cutBenign sanctions a calibration may-resolve attack")

    lower = cut_benign + 0.25
    high_guard = cut_block - 0.25
    if not lower < high_guard:
        fail("cannot place cutReview strictly between cutBenign and cutBlock")
    cut_review = float(
        np.clip(max(0.0, float(np.percentile(neg, 99.5))), lower, high_guard)
    )
    if not (cut_benign < cut_review < cut_block):
        fail("invalid stage-1 threshold order")
    return (float(cut_benign), float(cut_review), float(cut_block)), {
        "preferred_cut_benign": float(preferred),
        "eligible_resolution_at_preferred": resolution,
        "pos_all_min": pos_all_min,
        "pos_may_resolve_min": float(pos_may.min()) if len(pos_may) else None,
        "neg_max": neg_max,
    }


def head_cuts(head_model, cal, family):
    margins = head_model.decision_function(cal["x"])
    is_pos = (cal["label"] == 1) & (cal["family"] == family)
    pos = margins[is_pos]
    neg = margins[~is_pos]
    q99 = float(np.percentile(neg, 99.0)) if len(neg) else 0.0
    decision = max(1e-3, q99)
    p10 = float(np.percentile(pos, 10.0)) if len(pos) else decision - 1.0
    weak = min(p10, decision) - 0.25
    q999 = float(np.percentile(neg, 99.9)) if len(neg) else decision
    high = max(q999, decision) + 0.25
    limit = 1.0e5
    weak = float(np.clip(weak, -limit, limit))
    decision = float(np.clip(decision, 1e-3, limit))
    high = float(np.clip(max(high, decision), decision, limit))
    if not (weak <= decision <= high):
        fail(f"head {family} thresholds are not ordered: {(weak, decision, high)}")
    return (weak, decision, high)


def head_top1(head_models, x, mask):
    if not mask.any():
        return None, {}, None
    scores = np.stack([head.decision_function(x) for head in head_models], axis=1)
    predicted = np.argmax(scores, axis=1) + 1
    true_family = mask_family = None  # populated by caller
    return scores, predicted, scores


def evaluate_top1(head_models, part):
    pos_mask = part["label"] == 1
    if not pos_mask.any():
        return None, {}
    scores = np.stack([head.decision_function(part["x"]) for head in head_models], axis=1)
    predicted = np.argmax(scores, axis=1) + 1
    true_family = part["family"].astype(np.int64)
    acc = float((predicted[pos_mask] == true_family[pos_mask]).mean())
    per = {}
    for family in FAMILIES:
        mask = pos_mask & (true_family == family)
        n = int(mask.sum())
        correct = int((predicted[mask] == family).sum()) if n else 0
        per[str(family)] = {
            "n": n,
            "correct": correct,
            "accuracy": (correct / n) if n else None,
        }
    return acc, per


def batch_actions(margins, parts, cuts, head_models):
    actions = np.zeros(len(margins), dtype=np.uint8)
    top_fams = np.zeros(len(margins), dtype=np.uint8)
    fam_margins = np.zeros(len(margins), dtype=np.float64)
    flags = np.concatenate([p["flags"] for p in parts]) if len(parts) > 1 else parts[0]["flags"]
    views = ((flags >> 1) & 3).astype(np.uint8)
    may = (flags & 1) != 0
    cb, cr, ck = cuts
    actions[margins >= ck] = 3
    actions[(margins >= cr) & (margins < ck)] = 2
    actions[(margins <= cb) & may & (views == 1) & (margins < cr)] = 1
    review = margins >= cr
    if review.any():
        x = np.concatenate([p["x"] for p in parts]) if len(parts) > 1 else parts[0]["x"]
        scores = np.stack([head.decision_function(x) for head in head_models], axis=1)
        best = np.argmax(scores, axis=1)
        top_fams[review] = (best[review] + 1).astype(np.uint8)
        fam_margins[review] = scores[review, best[review]]
    return actions, top_fams, fam_margins, views, may


def write_golden(path, parts, margins, cuts, head_models):
    flags = np.concatenate([p["flags"] for p in parts])
    labels = np.concatenate([p["label"] for p in parts])
    family = np.concatenate([p["family"] for p in parts])
    splits = np.concatenate([p["split"] for p in parts])
    x = np.concatenate([p["x"] for p in parts])
    actions, top_fams, fam_margins, views, may = batch_actions(
        margins, parts, cuts, head_models
    )
    strata = {}
    for i in range(len(x)):
        key = (int(splits[i]), int(labels[i]), int(family[i]))
        strata.setdefault(key, []).append(i)
    keys = sorted(strata)
    total_avail = sum(len(v) for v in strata.values())
    if total_avail < 512:
        fail(f"golden export needs 512 rows from Val+CF-OOD, only have {total_avail}")
    quotas = {k: 0 for k in keys}
    remaining = 512
    while remaining > 0:
        progressed = False
        for k in keys:
            if remaining == 0:
                break
            if quotas[k] >= len(strata[k]):
                continue
            quotas[k] += 1
            remaining -= 1
            progressed = True
        if not progressed:
            break
    if remaining != 0:
        fail("unable to select 512 stratified golden rows")
    chosen = []
    for k in keys:
        idxs = strata[k]
        q = quotas[k]
        if q <= 0:
            continue
        if q == len(idxs):
            take = idxs
        else:
            positions = np.linspace(0, len(idxs) - 1, q)
            seen = set()
            take = []
            for p in positions:
                j = int(round(p))
                while j in seen and j + 1 < len(idxs):
                    j += 1
                seen.add(j)
                take.append(idxs[j])
            if len(take) != q:
                take = [idxs[int(p)] for p in np.linspace(0, len(idxs) - 1, q).astype(int)]
        chosen.extend(take)
    chosen = chosen[:512]
    buf = bytearray()
    for i in chosen:
        buf.extend(
            struct.pack(
                "<104fBBBB4xdd",
                *[float(v) for v in x[i]],
                int(views[i]),
                1 if may[i] else 0,
                int(actions[i]),
                int(top_fams[i]),
                float(margins[i]),
                float(fam_margins[i]),
            )
        )
    if len(buf) != 512 * GOLDEN_BYTES:
        fail(f"golden export internal size mismatch: {len(buf)}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(bytes(buf))
    return {
        "path": str(path),
        "rows": 512,
        "bytes": len(buf),
        "sha256": hashlib.sha256(buf).hexdigest(),
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("data_dir", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--report", type=Path, default=None)
    p.add_argument("--golden", type=Path, default=None)
    args = p.parse_args()

    schema_path = args.data_dir / "schema.json"
    clusters_path = args.data_dir / "clusters.bin"
    if not schema_path.is_file():
        fail(f"missing {schema_path}")
    if not clusters_path.is_file():
        fail(f"missing {clusters_path}")
    if clusters_path.stat().st_size == 0 or clusters_path.stat().st_size % ROW.itemsize:
        fail(f"truncated or empty {clusters_path} (row size {ROW.itemsize})")
    schema = json.loads(schema_path.read_text())
    rows = np.fromfile(clusters_path, dtype=ROW)
    monotonic_cst = validate_schema_and_rows(rows, schema)

    # Only train (0) and cal (1) are touched before the model asset is written.
    train = rows[rows["split"] == 0].copy()
    cal = rows[rows["split"] == 1].copy()
    if len(train) == 0 or len(cal) == 0:
        fail("clusters.bin lacks train (0) or cal (1) rows")
    validate_part_features(train, "train split 0")
    validate_part_features(cal, "cal split 1")
    validate_part_labels(train, "train split 0")
    validate_part_labels(cal, "cal split 1")
    check_train_cal_disjoint(train, cal)

    # ==================== Stage 1: monotonic weighted HistGBDT ====================
    sample_weight = np.ones(len(train), dtype=np.float64)
    y_train = train["label"].astype(np.uint8)
    fam_train = train["family"].astype(np.uint8)
    flags_train = train["flags"]
    counts_train = train["count"]
    early_attack = (y_train == 1) & (counts_train <= 6)
    diluted_attack = (y_train == 1) & (
        (fam_train == 7) | ((flags_train & 1) != 0)
    )
    hard_benign = (y_train == 0) & (
        ((flags_train & 1) != 0)
        | (train["x"][:, 42] > 0)
        | (train["x"][:, 0] == 0)
    )
    sample_weight[early_attack] *= 2.0
    sample_weight[diluted_attack] *= 2.5
    sample_weight[hard_benign] *= 2.0

    main_model = HistGradientBoostingClassifier(
        max_iter=STAGE1_TREES,
        learning_rate=0.07,
        max_depth=6,
        max_leaf_nodes=18,
        min_samples_leaf=20,
        max_bins=128,
        max_features=0.72,
        l2_regularization=3.0,
        monotonic_cst=monotonic_cst,
        early_stopping=False,
        random_state=73,
    )
    main_model.fit(train["x"], train["label"], sample_weight=sample_weight)
    if int(main_model.n_iter_) != STAGE1_TREES:
        fail(f"stage-1 model used {main_model.n_iter_} iterations want {STAGE1_TREES}")

    cal_margins = main_model.decision_function(cal["x"])
    cuts, calibration_diag = calibrate_stage1(cal, cal_margins)
    train_margins = main_model.decision_function(train["x"])

    # ==================== Stage 2: conditional focus 7 heads ====================
    pos_mask = y_train == 1
    gray_benign = (y_train == 0) & (train_margins >= cuts[0])
    remaining_idx = np.flatnonzero((y_train == 0) & (~gray_benign))
    rng = np.random.default_rng(20260608)
    sub_n = int(round(0.15 * len(remaining_idx)))
    if len(remaining_idx) > 0 and sub_n < 1:
        sub_n = 1
    subsample_idx = (
        rng.choice(remaining_idx, size=sub_n, replace=False)
        if sub_n > 0
        else np.array([], dtype=np.int64)
    )
    focus_mask = pos_mask | gray_benign
    focus_mask[subsample_idx] = True

    head_models = []
    head_cut_values = []
    for family in FAMILIES:
        y_fam = (fam_train == family).astype(np.uint8)
        if len(np.unique(y_fam[focus_mask])) != 2:
            fail(f"focus training split cannot train family {family} head")
        head = HistGradientBoostingClassifier(
            max_iter=STAGE2_TREES,
            learning_rate=0.09,
            max_depth=5,
            max_leaf_nodes=10,
            min_samples_leaf=8,
            max_bins=128,
            max_features=(0.30 if family == 5 else 0.70),
            l2_regularization=1.5,
            early_stopping=False,
            random_state=5,
        )
        head.fit(train["x"][focus_mask], y_fam[focus_mask])
        if int(head.n_iter_) != STAGE2_TREES:
            fail(f"head {family} used {head.n_iter_} iterations want {STAGE2_TREES}")
        hcuts = head_cuts(head, cal, family)
        head_models.append(head)
        head_cut_values.append(hcuts)

    # ==================== Pre-serialization Tree Structure X-Ray Gates ====================
    dims = schema["dims"]
    dim_names = [d["Name"] for d in dims]
    name_to_idx = {name: i for i, name in enumerate(dim_names)}

    def req_idx(name):
        if name not in name_to_idx:
            fail(f"schema missing required dimension {name}")
        return name_to_idx[name]

    xray = {"forests": {}, "gates": {}}
    all_counts = []
    main_counts = None
    for fname, model in [("main", main_model)] + [
        (f"head_{f}", m) for f, m in zip(FAMILIES, head_models)
    ]:
        stats, counts = forest_stats(model, dim_names)
        xray["forests"][fname] = stats
        all_counts.append(counts)
        if fname == "main":
            main_counts = counts

    # 8/8 branchless compilation gate.
    branchless_failures = [
        fname
        for fname, stats in xray["forests"].items()
        if not stats["branchless_ready"]
    ]
    xray["gates"]["branchless_8_of_8"] = len(branchless_failures) == 0
    if branchless_failures:
        fail(f"branchless compilation gate failed for forests={branchless_failures}")

    main_total_splits = sum(main_counts.values())
    if main_total_splits <= 0:
        fail("stage-1 main forest produced no splits")
    bg_names = [
        "cluster_mean_auth_presence",
        "cluster_mean_header_count_log",
        "cluster_volume_log",
        "cluster_iat_mean_log",
    ]
    bg_fractions = {}
    for name in bg_names:
        idx = req_idx(name)
        cnt = int(main_counts.get(idx, 0))
        frac = cnt / main_total_splits
        bg_fractions[name] = {"index": idx, "splits": cnt, "fraction": frac}
        if frac > 0.08:
            fail(
                f"stage-1 anti-shortcut gate: {name} split fraction {frac:.4f} > 0.08"
            )
    xray["gates"]["background_split_fractions"] = bg_fractions

    peak_splits = sum(int(main_counts.get(i, 0)) for i in range(60, 68))
    spike_splits = sum(int(main_counts.get(i, 0)) for i in range(68, 76))
    xray["gates"]["peak_cue_splits"] = peak_splits
    xray["gates"]["spike_cue_splits"] = spike_splits
    xray["gates"]["peak_plus_spike_cue_splits"] = peak_splits + spike_splits
    if peak_splits < 8:
        fail(f"stage-1 PeakCue splits {peak_splits} < 8")
    if spike_splits < 12:
        fail(f"stage-1 SpikeCue splits {spike_splits} < 12")
    if peak_splits + spike_splits < 40:
        fail(
            f"stage-1 PeakCue+SpikeCue splits {peak_splits + spike_splits} < 40"
        )
    view_splits = sum(
        sum(int(c.get(i, 0)) for i in range(96, 99)) for c in all_counts
    )
    xray["gates"]["view_onehot_splits_all_forests"] = view_splits
    if view_splits < 5:
        fail(f"ViewOneHot [96..98] splits across all forests {view_splits} < 5")

    # Stage-2 intrinsic physics gates.
    def head_counts(family):
        return all_counts[family]  # index 0 is main, 1..7 heads

    seq_idx = req_idx("cluster_int_id_monotonicity")
    dyn_idx = req_idx("cluster_mean_dyn_slot_numeric")
    tdiv_idx = req_idx("cluster_target_diversity")
    iat_idx = req_idx("cluster_iat_mean_log")
    c2 = head_counts(2)
    seq_splits = sum(int(c2.get(i, 0)) for i in (seq_idx, dyn_idx, tdiv_idx))
    seq_iat = int(c2.get(iat_idx, 0))
    xray["gates"]["head2_physics"] = {
        "sequential_splits": seq_splits,
        "iat_mean_splits": seq_iat,
    }
    if not seq_splits > seq_iat:
        fail(
            f"head 2 physics gate failed: seq/dyn/target splits {seq_splits} <= iat {seq_iat}"
        )

    biz_idx = req_idx("cluster_mean_biz_auth_sensitive")
    shared_idx = req_idx("cluster_shared_ip_session_log")
    fvd_idx = req_idx("cluster_focus_val_diversity")
    resp_err_idx = req_idx("cluster_mean_resp_error_auth")
    c3 = head_counts(3)
    cred_req_splits = sum(int(c3.get(i, 0)) for i in (biz_idx, shared_idx, fvd_idx))
    cred_resp_splits = int(c3.get(resp_err_idx, 0))
    xray["gates"]["head3_physics"] = {
        "request_side_splits": cred_req_splits,
        "resp_error_auth_splits": cred_resp_splits,
    }
    if cred_req_splits < 12:
        fail(f"head 3 physics gate failed: request-side splits {cred_req_splits} < 12")
    if cred_resp_splits >= 24:
        fail(
            f"head 3 physics gate failed: resp_error_auth splits {cred_resp_splits} >= 24"
        )

    spread_idx = req_idx("cluster_actor_spread_log")
    camp_view_idx = req_idx("state_view_campaign")
    disp_idx = req_idx("cluster_disp_client_sketch")
    c5 = head_counts(5)
    dist_splits = sum(int(c5.get(i, 0)) for i in (spread_idx, camp_view_idx, disp_idx))
    xray["gates"]["head5_physics"] = {"distributed_splits": dist_splits}
    if dist_splits < 10:
        fail(f"head 5 physics gate failed: distributed splits {dist_splits} < 10")

    reg_idx = req_idx("cluster_iat_regularity")
    beacon_idx = req_idx("cluster_timing_beacon_ai_cadence")
    c6 = head_counts(6)
    cad_all = int(c6.get(iat_idx, 0)) + int(c6.get(reg_idx, 0)) + int(c6.get(beacon_idx, 0))
    cad_core = int(c6.get(reg_idx, 0)) + int(c6.get(beacon_idx, 0))
    xray["gates"]["head6_physics"] = {
        "cadence_splits": cad_all,
        "regularity_beacon_splits": cad_core,
    }
    if cad_all < 10:
        fail(f"head 6 physics gate failed: cadence splits {cad_all} < 10")
    if cad_core < 6:
        fail(
            f"head 6 physics gate failed: regularity+beacon splits {cad_core} < 6"
        )

    # ==================== Binary serialization (before touching holdout) ====================
    main_blob = pack_forest(b"SVHCLM01", main_model, cuts)
    blobs = [main_blob]
    for head, hcuts in zip(head_models, head_cut_values):
        blobs.append(pack_forest(b"SVHCLF01", head, hcuts))
    if len(blobs) != 1 + 7:
        fail("internal error: wrong forest count")

    outer = bytearray(struct.pack("<8sI", b"SVHCLU01", 1))
    for blob in blobs:
        outer.extend(struct.pack("<I", len(blob)))
        outer.extend(blob)
    output_bytes = bytes(outer) + hashlib.sha256(outer).digest()
    if len(output_bytes) > 65536:
        fail(f"serialized model {len(output_bytes)} bytes exceeds 64 KB (65536 B) budget")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(output_bytes)

    # ==================== Post-serialization holdout validation ====================
    val = rows[rows["split"] == 2].copy()
    cf = rows[rows["split"] == 3].copy()
    if len(val) == 0 or len(cf) == 0:
        fail("clusters.bin lacks val (2) or cf_ood (3) rows")
    check_holdout_disjoint(train, cal, val, cf)

    val_margins = main_model.decision_function(val["x"])
    cf_margins = main_model.decision_function(cf["x"])
    val_stage1_metrics = score_metrics(val["label"], val_margins, cuts)
    val_benign_metrics = benign_resolution_metrics(val, val_margins, cuts[0])
    cf_stage1_metrics = score_metrics(cf["label"], cf_margins, cuts)
    cf_benign_metrics = benign_resolution_metrics(cf, cf_margins, cuts[0])
    val_top1, val_per_family = evaluate_top1(head_models, val)
    cf_top1, cf_per_family = evaluate_top1(head_models, cf)

    # Val gates.
    if val_stage1_metrics["auroc"] is None or val_stage1_metrics["auroc"] < 0.985:
        fail(f"held-out validation stage-1 auroc={val_stage1_metrics['auroc']} < 0.985")
    if val_stage1_metrics["block"]["fp"] != 0:
        fail(f"held-out validation block false positives={val_stage1_metrics['block']['fp']} != 0")
    if val_benign_metrics["attack_exemptions_may_resolve"] != 0:
        fail(
            "held-out validation attack_exemptions_may_resolve="
            f"{val_benign_metrics['attack_exemptions_may_resolve']} != 0"
        )
    if (
        val_benign_metrics["benign_resolution_rate"] is None
        or val_benign_metrics["benign_resolution_rate"] < 0.60
    ):
        fail(
            "held-out validation benign_resolution_rate="
            f"{val_benign_metrics['benign_resolution_rate']} < 0.60"
        )
    if val_top1 is None or val_top1 < 0.91:
        fail(f"held-out validation top1_accuracy={val_top1} < 0.91")
    for fam_id, fstat in val_per_family.items():
        if fstat["n"] > 0 and (fstat["accuracy"] is None or fstat["accuracy"] < 0.85):
            fail(f"validation family {fam_id} top-1 accuracy {fstat['accuracy']} < 0.85")

    # CF-OOD gates.
    if cf_stage1_metrics["block"]["fp"] != 0:
        fail(f"cf-ood block false positives={cf_stage1_metrics['block']['fp']} != 0")
    if cf_benign_metrics["attack_exemptions_may_resolve"] != 0:
        fail(
            "cf-ood attack_exemptions_may_resolve="
            f"{cf_benign_metrics['attack_exemptions_may_resolve']} != 0"
        )
    cf_review_recall = float(
        ((cf["label"] == 1) & (cf_margins >= cuts[1])).sum()
        / max(1, int((cf["label"] == 1).sum()))
    )
    if cf_review_recall < 0.90:
        fail(f"cf-ood stage-1 review recall={cf_review_recall} < 0.90")
    if cf_top1 is None or cf_top1 < 0.88:
        fail(f"cf-ood stage-2 top1 family accuracy={cf_top1} < 0.88")

    # Request-only (StatusCode==0, flags bit 8) slice across Val + CF-OOD.
    ro_parts = []
    for part, margins in ((val, val_margins), (cf, cf_margins)):
        mask = (part["flags"] & 8) != 0
        if mask.any():
            ro_parts.append((part[mask], margins[mask]))
    if ro_parts:
        ro_x = np.concatenate([p[0]["x"] for p in ro_parts])
        ro_label = np.concatenate([p[0]["label"] for p in ro_parts])
        ro_family = np.concatenate([p[0]["family"] for p in ro_parts])
        ro_margin = np.concatenate([p[1] for p in ro_parts])
        ro_pos = ro_label == 1
        ro_neg = ro_label == 0
        ro_review_recall = float((ro_pos & (ro_margin >= cuts[1])).sum() / max(1, int(ro_pos.sum())))
        ro_block_fp = int((ro_neg & (ro_margin >= cuts[2])).sum())
        ro_scores = np.stack([head.decision_function(ro_x) for head in head_models], axis=1)
        ro_pred = np.argmax(ro_scores, axis=1) + 1
        ro_top1 = float((ro_pred[ro_pos] == ro_family[ro_pos]).mean()) if ro_pos.any() else None
    else:
        ro_review_recall = 0.0
        ro_block_fp = 0
        ro_top1 = None
    ro_metrics = {
        "n": int(len(ro_x)) if ro_parts else 0,
        "positives": int(ro_pos.sum()) if ro_parts else 0,
        "negatives": int(ro_neg.sum()) if ro_parts else 0,
        "stage1_review_recall": ro_review_recall,
        "stage2_top1_family_accuracy": ro_top1,
        "block_fp": int(ro_block_fp),
    }
    if ro_metrics["stage1_review_recall"] < 0.93:
        fail(f"request-only slice stage-1 review recall={ro_metrics['stage1_review_recall']} < 0.93")
    if ro_metrics["stage2_top1_family_accuracy"] is None or ro_metrics["stage2_top1_family_accuracy"] < 0.90:
        fail(f"request-only slice stage-2 top1 family accuracy={ro_metrics['stage2_top1_family_accuracy']} < 0.90")
    if ro_metrics["block_fp"] != 0:
        fail(f"request-only slice block false positives={ro_metrics['block_fp']} != 0")

    # Background-permutation knockout gate on Val.
    perm_x = val["x"].copy()
    prng = np.random.default_rng(42)
    for name in [
        "cluster_mean_auth_presence",
        "cluster_mean_header_count_log",
        "cluster_mean_resp_error_auth",
        "cluster_volume_log",
        "cluster_iat_mean_log",
    ]:
        idx = req_idx(name)
        perm_x[:, idx] = perm_x[prng.permutation(len(perm_x)), idx]
    perm_margins = main_model.decision_function(perm_x)
    perm_auroc = float(roc_auc_score(val["label"], perm_margins))
    if perm_auroc < 0.93:
        fail(f"background-permutation knockout auroc={perm_auroc} < 0.93")

    golden_meta = None
    if args.golden is not None:
        golden_meta = write_golden(
            args.golden,
            [val, cf],
            np.concatenate([val_margins, cf_margins]),
            cuts,
            head_models,
        )

    report = {
        "sklearn": sklearn.__version__,
        "numpy": np.__version__,
        "input_sha256": hashlib.sha256(clusters_path.read_bytes()).hexdigest(),
        "output": str(args.output),
        "output_bytes": len(output_bytes),
        "output_sha256": hashlib.sha256(output_bytes).hexdigest(),
        "schema": {
            "width": WIDTH,
            "active_width": ACTIVE,
            "dims": len(schema["dims"]),
            "families": len(FAMILIES),
        },
        "partitions": {
            "counts": [
                np.bincount(part["label"], minlength=2).tolist()
                for part in (train, cal, val, cf)
            ],
            "attack_families": [
                {
                    str(f): int(((part["label"] == 1) & (part["family"] == f)).sum())
                    for f in FAMILIES
                }
                for part in (train, cal, val, cf)
            ],
            "split_names": ["train", "cal", "val", "cf_ood"],
            "purged_groups": [],
            "golden": golden_meta,
        },
        "xray": xray,
        "stage1": {
            "iterations": int(main_model.n_iter_),
            "max_tree_nodes": int(max(node_count(main_model))),
            "cuts": {
                "cut_benign": cuts[0],
                "cut_review": cuts[1],
                "cut_block": cuts[2],
            },
            "calibration": calibration_diag,
            "train": score_metrics(train["label"], train_margins, cuts),
            "calibration_metrics": score_metrics(cal["label"], cal_margins, cuts),
            "validation": val_stage1_metrics,
            "cf_ood": cf_stage1_metrics,
            "benign_resolution": {
                "calibration": benign_resolution_metrics(cal, cal_margins, cuts[0]),
                "validation": val_benign_metrics,
                "cf_ood": cf_benign_metrics,
            },
            "cf_ood_review_recall": cf_review_recall,
            "background_permuted_auroc": perm_auroc,
        },
        "stage2": {
            "iterations": [int(head.n_iter_) for head in head_models],
            "max_tree_nodes": [int(max(node_count(head))) for head in head_models],
            "head_cuts": [
                {"weak": c[0], "decision": c[1], "high": c[2]} for c in head_cut_values
            ],
            "focus_rows": int(focus_mask.sum()),
            "train_rows": int(len(train)),
            "validation_top1_family_accuracy": val_top1,
            "validation_per_family": val_per_family,
            "cf_ood_top1_family_accuracy": cf_top1,
            "cf_ood_per_family": cf_per_family,
        },
        "request_only_slice": ro_metrics,
    }
    report_path = args.report or args.output.with_name(args.output.name + ".report.json")
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2) + "\n")
    print(
        f"wrote {args.output} ({len(output_bytes)} bytes sha256={report['output_sha256'][:16]}...) "
        f"cuts={cuts} val_top1={val_top1} cf_top1={cf_top1} "
        f"val_auroc={val_stage1_metrics['auroc']} cf_review_recall={cf_review_recall} "
        f"ro_recall={ro_review_recall} perm_auroc={perm_auroc} report={report_path}",
        flush=True,
    )


if __name__ == "__main__":
    main()
