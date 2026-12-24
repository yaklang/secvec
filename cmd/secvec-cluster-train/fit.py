"""Train the 104d Stateful Secondary Analysis cluster model.

Usage:
    python3 cmd/secvec-cluster-train/fit.py <data_dir> <output_svhf_path> [--report <report_json_path>]

The data directory must contain schema.json and clusters.bin (432-byte rows)
written by cmd/secvec-cluster-train. The output is an outer SVHCLU01 bundle
with one Stage-1 abstaining forest (SVHCLM01, 88 trees) and seven Stage-2
threat-family attribution heads (SVHCLF01, 24 trees each).
"""

import argparse
import hashlib
import json
import os
import struct
import sys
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


def fail(message):
    raise SystemExit("secvec-cluster-train/fit.py: " + message)


def node_count(model):
    return [len(tree.nodes) for (tree,) in model._predictors]


def check_tree_limits(model, name, max_nodes=63):
    sizes = node_count(model)
    if not sizes or max(sizes) > max_nodes:
        fail(f"{name} has invalid tree node count {max(sizes) if sizes else 0} > {max_nodes}")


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


def validate_and_clean(rows, schema):
    if len(rows) == 0:
        fail("clusters.bin is empty")
    if np.any(rows["split"] > 2):
        fail("invalid split value")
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
    if not np.isfinite(rows["x"]).all():
        fail("non-finite feature value in clusters.bin")
    # Padding coordinates [99..103] must be zero.
    if np.any(rows["x"][:, ACTIVE:] != 0):
        fail("reserved alignment padding coordinates [99..103] must stay zero")

    dims = schema.get("dims")
    if not isinstance(dims, list) or len(dims) != WIDTH:
        fail(f"schema.json must contain exactly {WIDTH} dims")
    monotonic_cst = []
    for i, dim in enumerate(dims):
        if int(dim.get("Index", i)) != i:
            fail(f"schema dims[{i}] has wrong Index")
        monotonic_cst.append(int(dim["Monotonic"]))

    masks = [rows["split"] == i for i in range(3)]
    raw_parts = [rows[m].copy() for m in masks]
    group_sets = [set(part["group_id"].tolist()) for part in raw_parts]
    for i in range(3):
        for j in range(i + 1, 3):
            overlap = group_sets[i] & group_sets[j]
            if overlap:
                fail(f"group_id sets overlap between split {i} and split {j}: {len(overlap)} groups")

    # Purge cross-split exact feature leakage by whole scenario group.
    seen = set()
    parts = []
    purged_groups = []
    for split_idx, part in enumerate(raw_parts):
        keys = [part["x"][i, :ACTIVE].tobytes() for i in range(len(part))]
        if split_idx > 0 and len(part):
            leaked = [k in seen for k in keys]
            if any(leaked):
                bad_groups = set(part["group_id"][np.asarray(leaked)].tolist())
                purged_groups.extend(sorted(int(g) for g in bad_groups))
                part = part[~np.isin(part["group_id"], list(bad_groups))]
                keys = [part["x"][i, :ACTIVE].tobytes() for i in range(len(part))]
        for key in keys:
            seen.add(key)
        parts.append(part)

    # Re-verify zero cross-split duplicates and group disjointness after purge.
    key_sets = [
        {part["x"][i, :ACTIVE].tobytes() for i in range(len(part))} for part in parts
    ]
    for i in range(3):
        for j in range(i + 1, 3):
            if key_sets[i] & key_sets[j]:
                fail(f"cross-split duplicate feature vectors remain between {i} and {j}")
            groups_i = set(parts[i]["group_id"].tolist())
            groups_j = set(parts[j]["group_id"].tolist())
            if groups_i & groups_j:
                fail(f"group leakage remains between split {i} and {j}")

    for i, part in enumerate(parts):
        labels = np.bincount(part["label"], minlength=2).tolist()
        if min(labels) < 1:
            fail(f"split {i} lacks both labels: counts={labels}")
        fams = sorted(set(int(f) for f in part["family"][part["label"] == 1]))
        if fams != list(FAMILIES):
            fail(f"split {i} lacks all 7 threat families: present={fams}")
    return parts, monotonic_cst, purged_groups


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

    # Strictly below every attack and attack-may-resolve bound. The tiny
    # decrement preserves strictness even when several bounds coincide.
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
        # The preferred cut resolves too few eligible benign rows. Raising the
        # benign cut as far as safely possible improves resolution; it must stay
        # strictly below every calibration attack (including may-resolve attacks)
        # and leave enough room to place cutReview below cutBlock.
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
    return (float(cut_benign), cut_review, float(cut_block)), {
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


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("data_dir", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--report", type=Path, default=None)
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
    (train, cal, val), monotonic_cst, purged_groups = validate_and_clean(rows, schema)

    # ==================== Stage 1: main 88-tree abstaining forest ====================
    main_model = HistGradientBoostingClassifier(
        max_iter=STAGE1_TREES,
        learning_rate=0.08,
        max_depth=5,
        max_leaf_nodes=16,
        min_samples_leaf=16,
        max_bins=128,
        l2_regularization=2.0,
        monotonic_cst=monotonic_cst,
        early_stopping=False,
        random_state=73,
    )
    main_model.fit(train["x"], train["label"])
    if int(main_model.n_iter_) != STAGE1_TREES:
        fail(f"stage-1 model used {main_model.n_iter_} iterations want {STAGE1_TREES}")
    check_tree_limits(main_model, "stage-1 main")

    cal_margins = main_model.decision_function(cal["x"])
    cuts, calibration_diag = calibrate_stage1(cal, cal_margins)
    train_margins = main_model.decision_function(train["x"])

    # ==================== Stage 2: 7 attribution heads (24 trees each) ====================
    head_models = []
    head_cut_values = []
    for family in FAMILIES:
        y_fam = (train["family"] == family).astype(np.uint8)
        if len(np.unique(y_fam)) != 2:
            fail(f"training split cannot train family {family} head")
        head = HistGradientBoostingClassifier(
            max_iter=STAGE2_TREES,
            learning_rate=0.10,
            max_depth=4,
            max_leaf_nodes=12,
            min_samples_leaf=10,
            max_bins=128,
            l2_regularization=1.5,
            early_stopping=False,
            random_state=100 + family,
        )
        head.fit(train["x"], y_fam)
        if int(head.n_iter_) != STAGE2_TREES:
            fail(f"head {family} used {head.n_iter_} iterations want {STAGE2_TREES}")
        check_tree_limits(head, f"stage-2 head {family}")
        hcuts = head_cuts(head, cal, family)
        head_models.append(head)
        head_cut_values.append(hcuts)

    # ==================== Binary serialization ====================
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
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(output_bytes)

    # ==================== Metrics ====================
    val_margins = main_model.decision_function(val["x"])
    val_head_margins = [head.decision_function(val["x"]) for head in head_models]
    val_pos_mask = val["label"] == 1
    top1_accuracy = None
    per_family_top1 = {}
    if val_pos_mask.any():
        scores = np.stack(val_head_margins, axis=1)
        predicted = np.argmax(scores, axis=1) + 1
        true_family = val["family"].astype(np.int64)
        top1_accuracy = float((predicted[val_pos_mask] == true_family[val_pos_mask]).mean())
        for family in FAMILIES:
            mask = val_pos_mask & (true_family == family)
            n = int(mask.sum())
            correct = int((predicted[mask] == family).sum()) if n else 0
            per_family_top1[str(family)] = {
                "n": n,
                "correct": correct,
                "accuracy": (correct / n) if n else None,
            }

    def benign_with_cuts(part, margins):
        base = benign_resolution_metrics(part, margins, cuts[0])
        diluted = (part["label"] == 1) & (part["family"] == 7)
        base["diluted_family7"] = {
            "n": int(diluted.sum()),
            "detected_review": int((diluted & (margins >= cuts[1])).sum()),
            "detected_block": int((diluted & (margins >= cuts[2])).sum()),
            "exemptions_all": int((diluted & (margins <= cuts[0])).sum()),
            "exemptions_may_resolve": int(
                (diluted & ((part["flags"] & 1) != 0) & (margins <= cuts[0])).sum()
            ),
        }
        return base

    val_stage1_metrics = score_metrics(val["label"], val_margins, cuts)
    val_benign_metrics = benign_with_cuts(val, val_margins)
    if val_stage1_metrics["auroc"] is None or val_stage1_metrics["auroc"] < 0.985:
        fail(
            f"held-out validation stage-1 auroc={val_stage1_metrics['auroc']} < 0.985"
        )
    if val_stage1_metrics["block"]["fp"] != 0:
        fail(
            f"held-out validation block false positives={val_stage1_metrics['block']['fp']} != 0"
        )
    if val_benign_metrics["attack_exemptions_may_resolve"] != 0:
        fail(
            "held-out validation attack_exemptions_may_resolve="
            f"{val_benign_metrics['attack_exemptions_may_resolve']} != 0"
        )
    if (
        val_benign_metrics["benign_resolution_rate"] is None
        or val_benign_metrics["benign_resolution_rate"] < 0.55
    ):
        fail(
            "held-out validation benign_resolution_rate="
            f"{val_benign_metrics['benign_resolution_rate']} < 0.55"
        )
    if top1_accuracy is None or top1_accuracy < 0.92:
        fail(f"held-out validation top1_accuracy={top1_accuracy} < 0.92")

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
                np.bincount(part["label"], minlength=2).tolist() for part in (train, cal, val)
            ],
            "attack_families": [
                {
                    str(f): int(((part["label"] == 1) & (part["family"] == f)).sum())
                    for f in FAMILIES
                }
                for part in (train, cal, val)
            ],
            "purged_groups": purged_groups,
        },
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
            "benign_resolution": {
                "calibration": benign_with_cuts(cal, cal_margins),
                "validation": val_benign_metrics,
            },
        },
        "stage2": {
            "iterations": [int(head.n_iter_) for head in head_models],
            "max_tree_nodes": [int(max(node_count(head))) for head in head_models],
            "head_cuts": [
                {"weak": c[0], "decision": c[1], "high": c[2]} for c in head_cut_values
            ],
            "validation_top1_family_accuracy": top1_accuracy,
            "validation_per_family": per_family_top1,
        },
    }
    report_path = args.report or args.output.with_name(args.output.name + ".report.json")
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2) + "\n")
    print(
        f"wrote {args.output} ({len(output_bytes)} bytes sha256={report['output_sha256'][:16]}...) "
        f"cuts={cuts} val_top1={top1_accuracy} report={report_path}",
        flush=True,
    )


if __name__ == "__main__":
    main()
