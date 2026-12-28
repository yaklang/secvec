"""Train the 104d Stateful Secondary Analysis cluster model.

Usage:
    python3 cmd/secvec-cluster-train/fit.py <data_dir> <output_svhf_path> \
        [--report <report_json_path>] [--golden <golden_bin_path>] \
        [--ablate] [--receipt <receipt_json_path>] \
        [--verify-receipt <receipt_json_path>]

The data directory must contain schema.json and clusters.bin (row width/bytes
declared by schema.json) written by cmd/secvec-cluster-train, plus optional
groups.jsonl for cohort weighting and diagnostics. Split ids are read from
schema.json (0=train, 1=cal, 2=val, 3=cf_ood by default).
"""

import argparse
import hashlib
import json
import math
import os
import struct
import sys
import zlib
from collections import Counter, defaultdict
from pathlib import Path

os.environ["OMP_NUM_THREADS"] = "1"
os.environ["OPENBLAS_NUM_THREADS"] = "1"

import numpy as np
import sklearn
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import average_precision_score, roc_auc_score

# These are only fallbacks for standalone unit tests; the trainer reads all of
# them from schema.json.
DEFAULT_WIDTH = 104
DEFAULT_ACTIVE = 99
DEFAULT_ROW_FLAGS = {
    "may_resolve_benign": 1,
    "view_shift": 1,
    "view_mask": 6,
    "request_only": 8,
    "warm_table": 16,
    "pure_behavioral": 32,
    "early_horizon": 64,
}
DEFAULT_VIEWS = {"actor": 0, "route_shape": 1, "campaign": 2}

STAGE1_TREES = 88
STAGE2_TREES = 24
STAGE1_MARGIN_SCALE = 1.0
GOLDEN_ROWS = 512

HARD_BENIGN_QUADRANTS = {"N2", "N2_ops", "Twin_Blue", "Twin"}
OPS_AND_TWINS_QUADRANTS = {"N2_ops", "Twin_Blue", "Twin"}


def is_ops_or_twins_meta(meta):
    q = str(meta.get("quadrant") or "")
    tpl = str(meta.get("template_group") or "")
    src = str(meta.get("source_group") or "")
    return (
        q in OPS_AND_TWINS_QUADRANTS
        or tpl.startswith("N2_ops")
        or tpl.startswith("Twin_Blue")
        or src.startswith("ops:")
        or src.startswith("twin:")
    )


def is_hard_benign_meta(meta):
    q = str(meta.get("quadrant") or "")
    tpl = str(meta.get("template_group") or "")
    src = str(meta.get("source_group") or "")
    return (
        q in HARD_BENIGN_QUADRANTS
        or tpl.startswith("N2_ops")
        or tpl.startswith("Twin_Blue")
        or src.startswith("ops:")
        or src.startswith("twin:")
    )


def benign_cohort_tag(meta):
    q = str(meta.get("quadrant") or "")
    tpl = str(meta.get("template_group") or "")
    if q:
        return f"q:{q}|t:{tpl}"
    return f"t:{tpl}"

# Conceptual dimension aliases resolved against schema.json dims. No coordinate
# indices are hard-coded anywhere in the trainer.
DIM_ALIASES = {
    "biz_admin_debug": [
        "cluster_biz_admin_debug",
        "cluster_mean_biz_admin_debug",
        "cluster_biz_admin_debug_signal",
        "cluster_mean_biz_auth_sensitive",
    ],
}

ABLATION_VARIANTS = (
    ("no_peak_spike", ("peak_cue", "spike_cue")),
    ("no_jitter", ("jitter",)),
    ("no_parent_dev", ("parent_dev",)),
    ("no_relational", ("relational",)),
    ("no_timing", ("timing",)),
    ("no_state_view", ("state_view",)),
)


def fail(message):
    raise SystemExit("secvec-cluster-train/fit.py: " + message)


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    return sha256_bytes(Path(path).read_bytes())


def make_row_dtype(width):
    return np.dtype(
        [
            ("split", "u1"),
            ("label", "u1"),
            ("family", "u1"),
            ("flags", "u1"),
            ("count", "<u4"),
            ("group_id", "<u8"),
            ("x", "<f4", width),
        ]
    )


class DimCtx:
    def __init__(self, schema):
        if not isinstance(schema, dict):
            fail("schema.json must contain a JSON object")
        try:
            self.width = int(schema["width"])
            self.active = int(schema["active_width"])
            self.dims = list(schema["dims"])
            self.splits = {k: int(v) for k, v in schema["splits"].items()}
            self.row_flags = {k: int(v) for k, v in schema["row_flags"].items()}
            self.views = {k: int(v) for k, v in schema["views"].items()}
            self.feature_groups = {
                k: {"start": int(v["start"]), "end": int(v["end"])}
                for k, v in schema["feature_groups"].items()
            }
            self.bg_guard_dims = list(schema["background_guard_dims"])
            self.families = [int(f["index"]) for f in schema["families"]]
        except (KeyError, TypeError, ValueError) as exc:
            fail(f"schema.json is missing required self-describing field: {exc}")
        if len(self.dims) != self.width:
            fail(f"schema.json width={self.width} but dims={len(self.dims)}")
        if not isinstance(self.active, int) or not (0 < self.active <= self.width):
            fail(f"invalid schema active_width={self.active}")
        self.dim_names = [d["Name"] for d in self.dims]
        self.name_to_idx = {name: i for i, name in enumerate(self.dim_names)}
        for i, dim in enumerate(self.dims):
            if int(dim.get("Index", i)) != i:
                fail(f"schema dims[{i}] has wrong Index")
        self.monotonic_cst = [int(d["Monotonic"]) for d in self.dims]

    def req(self, name):
        if name not in self.name_to_idx:
            fail(f"schema missing required dimension {name}")
        return self.name_to_idx[name]

    def resolve(self, concept):
        if concept in self.name_to_idx:
            return self.name_to_idx[concept], concept
        candidates = [concept] + DIM_ALIASES.get(concept, [])
        for name in candidates:
            if name in self.name_to_idx:
                return self.name_to_idx[name], name
        # Fall back to a unique suffix match so minor naming variants work.
        for name in candidates:
            matches = [
                i
                for i, dim_name in enumerate(self.dim_names)
                if dim_name == name or dim_name.endswith("_" + name)
            ]
            if len(matches) == 1:
                return matches[0], self.dim_names[matches[0]]
        fail(f"schema missing required dimension concept {concept!r}")

    def group_indices(self, group):
        if group not in self.feature_groups:
            fail(f"schema missing feature group {group}")
        r = self.feature_groups[group]
        return range(r["start"], r["end"] + 1)

    def group_count(self, counts, group):
        return int(sum(int(counts.get(i, 0)) for i in self.group_indices(group)))


def load_group_meta(data_dir):
    path = Path(data_dir) / "groups.jsonl"
    meta = {}
    if not path.exists():
        return meta
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            if "group_id" in rec:
                meta[int(rec["group_id"])] = rec
    return meta


def meta_for(group_meta, group_id):
    if not group_meta:
        return {}
    gid = int(group_id)
    rec = group_meta.get(gid)
    if rec is None:
        rec = group_meta.get(str(gid))
    return rec or {}


def compute_causal_cohort_weights(train_rows, group_meta, row_flags, dim_idx=None):
    """Causal early-horizon intra-session mass + template-group power capping."""
    n = len(train_rows)
    if n == 0:
        return np.zeros(0, dtype=np.float64)
    flags_spec = dict(DEFAULT_ROW_FLAGS)
    if row_flags:
        flags_spec.update({k: int(v) for k, v in row_flags.items()})

    early_bit = flags_spec["early_horizon"]
    may_bit = flags_spec["may_resolve_benign"]
    pure_bit = flags_spec["pure_behavioral"]
    req_only_bit = flags_spec["request_only"]

    labels = train_rows["label"].astype(np.int64)
    fams = train_rows["family"].astype(np.int64)
    flags = train_rows["flags"].astype(np.int64)
    counts = train_rows["count"].astype(np.float64)
    gids = train_rows["group_id"]

    session_rows = defaultdict(list)
    for i in range(n):
        session_rows[int(gids[i])].append(i)

    weights = np.zeros(n, dtype=np.float64)
    session_info = {}
    for gid, idxs in session_rows.items():
        idxs_arr = np.asarray(idxs, dtype=np.int64)
        m = len(idxs_arr)
        lab = int(labels[idxs_arr[0]])
        fam = int(fams[idxs_arr[0]])
        if lab == 1:
            raw = np.empty(m, dtype=np.float64)
            for k, i in enumerate(idxs_arr):
                is_early = ((int(flags[i]) & early_bit) != 0) or (counts[i] <= 6.0)
                if is_early:
                    raw[k] = 3.0
                else:
                    raw[k] = 1.0 / math.sqrt(max(1.0, float(counts[i]) / 6.0))
            raw /= float(raw.sum())
            total_mass = 1.0 + 0.25 * math.log2(max(1, m))
            weights[idxs_arr] = raw * total_mass
        else:
            total_mass = 1.0 + 0.20 * math.log2(max(1, m))
            weights[idxs_arr] = total_mass / float(m)
        rec = meta_for(group_meta, gid)
        template = str(rec.get("template_group") or "").strip()
        if not template:
            template = f"{lab}:{fam}"
        session_info[gid] = (lab, fam, template)

    # Cohort template_group power=0.5 mass capping within each (label, family).
    strata = defaultdict(lambda: defaultdict(set))
    for gid, (lab, fam, template) in session_info.items():
        strata[(lab, fam)][template].add(gid)
    template_factor = {}
    for key, templates in strata.items():
        counts_by_template = {t: len(gs) for t, gs in templates.items()}
        avg_sessions = sum(counts_by_template.values()) / max(1, len(counts_by_template))
        factors = {}
        for t, n_g in counts_by_template.items():
            factors[t] = float(
                np.clip(
                    math.sqrt(avg_sessions / max(1.0, float(n_g))), 0.45, 2.25
                )
            )
        template_factor[key] = factors
    for gid, idxs in session_rows.items():
        lab, fam, template = session_info[gid]
        weights[np.asarray(idxs, dtype=np.int64)] *= template_factor[(lab, fam)][template]

    # Hard-case cohort multipliers.
    diluted_attack = (labels == 1) & ((fams == 7) | ((flags & may_bit) != 0))
    pure_attack = (labels == 1) & ((flags & pure_bit) != 0)
    request_only = (flags & req_only_bit) != 0
    weights[diluted_attack] *= 2.2
    weights[pure_attack] *= 1.6
    weights[request_only] *= 1.4

    cohort_meta = [meta_for(group_meta, int(gids[i])) for i in range(n)]
    hard_cohort = np.fromiter(
        (is_hard_benign_meta(m) for m in cohort_meta), dtype=bool, count=n
    )
    hard_benign = (labels == 0) & (hard_cohort | ((flags & may_bit) != 0))
    if dim_idx:
        x = train_rows["x"]
        resp_idx = dim_idx.get("resp_error_auth")
        auth_idx = dim_idx.get("auth_presence")
        if resp_idx is not None:
            hard_benign |= (labels == 0) & (x[:, resp_idx] > 0)
        if auth_idx is not None:
            hard_benign |= (labels == 0) & (x[:, auth_idx] == 0)
    weights[hard_benign] *= 2.0

    mean_w = float(weights.mean())
    if not np.isfinite(mean_w) or mean_w <= 0:
        fail("causal cohort weighting produced non-positive mean weight")
    weights /= mean_w
    return weights


def feature_key_set(part, active):
    if len(part) == 0:
        return set()
    return {part["x"][i, :active].tobytes() for i in range(len(part))}


def validate_part_features(part, name, ctx):
    if len(part) == 0:
        return
    if not np.isfinite(part["x"]).all():
        fail(f"non-finite feature value in {name}")
    if np.any(part["x"][:, ctx.active : ctx.width] != 0):
        fail(
            f"{name}: reserved alignment padding coordinates "
            f"[{ctx.active}..{ctx.width - 1}] must stay zero"
        )


def validate_part_labels(part, name, ctx):
    labels = np.bincount(part["label"], minlength=2).tolist()
    if min(labels) < 1:
        fail(f"{name} lacks both labels: counts={labels}")
    fams = sorted(set(int(f) for f in part["family"][part["label"] == 1]))
    if fams != list(ctx.families):
        fail(f"{name} lacks all 7 threat families: present={fams} expected={ctx.families}")


def purge_cross_split_leakage(parts, ctx):
    """Reverse-order whole-session cascade purge: Holdout -> Cal -> Train."""
    train_name, cal_name = "train", "cal"
    split_names = ["train", "cal", "val", "cf_ood"]
    for name in split_names:
        validate_part_features(parts[name], name, ctx)

    group_sets = {
        name: set(int(g) for g in parts[name]["group_id"].tolist())
        for name in split_names
    }
    for i, a in enumerate(split_names):
        for b in split_names[i + 1 :]:
            overlap = group_sets[a] & group_sets[b]
            if overlap:
                fail(
                    f"group_id sets overlap between {a} and {b}: {len(overlap)} groups"
                )

    val_keys = feature_key_set(parts["val"], ctx.active)
    cf_keys = feature_key_set(parts["cf_ood"], ctx.active)
    if val_keys & cf_keys:
        fail(
            "cross-split exact feature overlap between val (2) and cf_ood (3): "
            f"{len(val_keys & cf_keys)} vectors"
        )
    holdout_keys = val_keys | cf_keys

    purged = {}

    def purge_against(name, against_keys):
        part = parts[name]
        drop_groups = set()
        for i in range(len(part)):
            key = part["x"][i, :ctx.active].tobytes()
            if key in against_keys:
                drop_groups.add(int(part["group_id"][i]))
        if not drop_groups:
            parts[name] = part
            purged[name] = {"sessions": 0, "rows": 0, "group_ids": []}
            return
        drop_arr = np.fromiter(drop_groups, dtype=np.uint64)
        keep = ~np.isin(part["group_id"], drop_arr)
        new_part = part[keep].copy()
        removed = int(len(part) - len(new_part))
        parts[name] = new_part
        purged[name] = {
            "sessions": int(len(drop_groups)),
            "rows": removed,
            "group_ids": sorted(int(g) for g in drop_groups),
        }

    purge_against(cal_name, holdout_keys)
    cal_keys = feature_key_set(parts[cal_name], ctx.active)
    purge_against(train_name, holdout_keys | cal_keys)
    return purged


def validate_all_parts(parts, ctx):
    for name in ("train", "cal", "val", "cf_ood"):
        validate_part_features(parts[name], name, ctx)
        validate_part_labels(parts[name], name, ctx)
    all_keys = {}
    for name in ("train", "cal", "val", "cf_ood"):
        all_keys[name] = feature_key_set(parts[name], ctx.active)
    for i, a in enumerate(("train", "cal", "val", "cf_ood")):
        for b in ("train", "cal", "val", "cf_ood")[i + 1 :]:
            overlap = all_keys[a] & all_keys[b]
            if overlap:
                fail(
                    f"exact feature overlap remains between {a} and {b}: "
                    f"{len(overlap)} vectors"
                )
    group_sets = {
        name: set(int(g) for g in parts[name]["group_id"].tolist())
        for name in ("train", "cal", "val", "cf_ood")
    }
    names = ("train", "cal", "val", "cf_ood")
    for i, a in enumerate(names):
        for b in names[i + 1 :]:
            if group_sets[a] & group_sets[b]:
                fail(f"group_id sets overlap between {a} and {b}")


def calibrate_stage1_session_level(cal, margins, group_meta, row_flags, views=None):
    """Session-level 3-view/full-lifecycle max calibration with cliff guard."""
    flags_spec = dict(DEFAULT_ROW_FLAGS)
    if row_flags:
        flags_spec.update({k: int(v) for k, v in row_flags.items()})
    view_spec = dict(DEFAULT_VIEWS)
    if views:
        view_spec.update({k: int(v) for k, v in views.items()})
    may_bit = flags_spec["may_resolve_benign"]
    view_mask = flags_spec["view_mask"]
    view_shift = flags_spec["view_shift"]
    route_shape_view = view_spec["route_shape"]
    labels = cal["label"]
    flags = cal["flags"].astype(np.int64)
    views_arr = (flags & view_mask) >> view_shift
    pos_mask = labels == 1
    neg_mask = labels == 0
    pos = margins[pos_mask]
    neg = margins[neg_mask]
    if len(pos) == 0 or len(neg) == 0:
        fail("calibration needs both positive and negative rows")
    pos_may_mask = pos_mask & ((flags & may_bit) != 0)
    pos_may = margins[pos_may_mask]
    pos_all_min = float(pos.min())
    pos_may_min = float(pos_may.min()) if len(pos_may) else None
    pos_layer0_mask = (
        pos_mask & (views_arr == route_shape_view) & ((flags & may_bit) != 0)
    )
    pos_layer0_min = (
        float(margins[pos_layer0_mask].min()) if pos_layer0_mask.any() else None
    )
    pos_groups = defaultdict(list)
    for i in np.flatnonzero(pos_mask):
        pos_groups[int(cal["group_id"][i])].append(int(i))
    pos_session_max_min = min(
        float(np.max(margins[np.asarray(idxs, dtype=np.int64)]))
        for idxs in pos_groups.values()
    )

    # Aggregate benign calibration rows to whole-session 3-view maxima.
    benign_sessions = {}
    benign_groups = defaultdict(list)
    for i in np.flatnonzero(neg_mask):
        benign_groups[int(cal["group_id"][i])].append(int(i))
    for gid, idxs in benign_groups.items():
        idx_arr = np.asarray(idxs, dtype=np.int64)
        sess_max = float(np.max(margins[idx_arr]))
        rec = meta_for(group_meta, gid)
        benign_sessions[gid] = {
            "group_id": int(gid),
            "session_group": str(rec.get("session_group") or f"group_{gid}"),
            "max_margin": sess_max,
            "rows": int(len(idx_arr)),
        }
    ranked = sorted(
        benign_sessions.values(), key=lambda r: (-r["max_margin"], r["group_id"])
    )
    top_benign = ranked[:5]
    m0 = ranked[0]["max_margin"]
    m2 = ranked[2]["max_margin"] if len(ranked) >= 3 else None
    cliff_warning = False
    outlier_session_group = None
    if len(ranked) >= 3 and (m0 - m2) > 3.0:
        cliff_warning = True
        outlier_session_group = ranked[0]["session_group"]
        print(
            "[CALIBRATION CLIFF WARNING] "
            f"session_group={outlier_session_group} group_id={ranked[0]['group_id']} "
            f"m0={m0:.6f} m2={m2:.6f} gap={m0 - m2:.6f}",
            flush=True,
        )

    if len(ranked) >= 20:
        m4 = ranked[min(4, len(ranked) - 1)]['max_margin']
        tail_pad = max(1.00, 0.75 * max(0.0, m0 - m4))
        cut_block = max(5.88, float(np.nextafter(m0, np.inf)) + tail_pad)
    else:
        cut_block = max(2.5, float(np.nextafter(m0, np.inf)) + 0.45)
    if int((neg >= cut_block).sum()) != 0:
        fail("cutBlock has false blocks on calibration benign rows")
    for rec in benign_sessions.values():
        if rec["max_margin"] >= cut_block:
            fail(f"cutBlock has false block on benign session {rec['session_group']}")

    # Layer-0 safety ceiling: only RouteShape rows explicitly marked
    # may_resolve_benign can ever trigger AutoResolveBenign in Go Layer-0.
    eps = 1e-6
    attack_guard = float(pos_session_max_min - 0.35 - eps)
    if pos_layer0_min is not None:
        attack_guard = min(attack_guard, float(pos_layer0_min - 1.25 - eps))
    elif pos_may_min is not None:
        attack_guard = min(attack_guard, float(pos_may_min - 0.25 - eps))
    order_guard = cut_block - 0.5 - eps
    safe_ceiling = min(attack_guard, order_guard)
    may_eligible = (
        neg_mask & ((flags & may_bit) != 0) & (views_arr == route_shape_view)
    )
    preferred_cap = -1.87 if int(may_eligible.sum()) >= 20 else -0.8
    preferred = min(preferred_cap, safe_ceiling)
    if may_eligible.any():
        resolution = float((margins[may_eligible] <= preferred).mean())
    else:
        resolution = 1.0
    if resolution >= 0.40:
        cut_benign = float(preferred)
    else:
        cut_benign = float(safe_ceiling)

    if not cut_benign <= attack_guard:
        fail(f"cutBenign {cut_benign} exceeds Layer-0 attack_guard {attack_guard}")
    if pos_layer0_min is not None and not cut_benign < pos_layer0_min - 1.25:
        fail(
            f"cutBenign {cut_benign} not strictly below min(pos_layer0)-1.25 "
            f"({pos_layer0_min - 1.25})"
        )
    if not cut_benign < pos_session_max_min - 0.35:
        fail(
            f"cutBenign {cut_benign} not strictly below "
            f"pos_session_max_min-0.35 ({pos_session_max_min - 0.35})"
        )
    if pos_layer0_mask.any() and int((margins[pos_layer0_mask] <= cut_benign).sum()) != 0:
        fail("cutBenign sanctions a calibration Layer-0 eligible attack")

    lower = cut_benign + 0.25
    high_guard = cut_block - 0.25
    if not lower < high_guard:
        fail("cannot place cutReview strictly between cutBenign and cutBlock")
    pct_target = float(np.percentile(neg, 98.2))
    cut_review = float(np.clip(max(0.0, pct_target), lower, high_guard))
    if not (cut_benign < cut_review < cut_block):
        fail("invalid stage-1 threshold order")
    return (float(cut_benign), float(cut_review), float(cut_block)), {
        "preferred_cut_benign": float(preferred),
        "eligible_resolution_at_preferred": resolution,
        "pos_all_min": pos_all_min,
        "pos_may_resolve_min": pos_may_min,
        "pos_layer0_eligible_min": pos_layer0_min,
        "pos_session_max_min": float(pos_session_max_min),
        "benign_session_max": float(m0),
        "benign_row_max": float(np.max(neg)),
        "top_benign_sessions": top_benign,
        "cliff_warning": bool(cliff_warning),
        "outlier_session_group": outlier_session_group,
        "review_percentile_target": 98.2,
        "review_percentile_margin": pct_target,
        "attack_guard": float(attack_guard),
        "order_guard": float(order_guard),
    }

def head_cuts(head_model, cal_x, cal, family):
    margins = head_model.decision_function(cal_x)
    is_pos = (cal["label"] == 1) & (cal["family"] == family)
    pos = margins[is_pos]
    neg = margins[~is_pos]
    if len(pos) == 0 or len(neg) == 0:
        fail(f"head {family} calibration needs both classes")
    q99 = float(np.percentile(neg, 99.0))
    decision = max(1e-3, q99)
    p10 = float(np.percentile(pos, 10.0))
    weak = min(p10, decision) - 0.25
    q999 = float(np.percentile(neg, 99.9))
    high = max(q999, decision) + 0.25
    limit = 1.0e5
    weak = float(np.clip(weak, -limit, limit))
    decision = float(np.clip(decision, 1e-3, limit))
    high = float(np.clip(max(high, decision), decision, limit))
    if not (weak <= decision <= high):
        fail(f"head {family} thresholds are not ordered: {(weak, decision, high)}")
    return (weak, decision, high)


def pack_forest(magic, model, cuts, feature_map=None):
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
            int(feature_map_width(feature_map)),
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
                raw_feature = int(node["feature_idx"])
                if feature_map is not None:
                    if not (0 <= raw_feature < len(feature_map)):
                        fail(
                            f"{magic}: raw feature index {raw_feature} outside "
                            f"column map len {len(feature_map)}"
                        )
                    feature = int(feature_map[raw_feature])
                else:
                    feature = raw_feature
                if not (0 <= feature < 255):
                    fail(f"{magic}: remapped feature index {feature} out of range")
                left, right = int(node["left"]), int(node["right"])
                value = float(node["num_threshold"])
            buf.extend(struct.pack("<BBBd", feature, left, right, value))
    return bytes(buf) + hashlib.sha256(buf).digest()


def feature_map_width(feature_map):
    # Preserve the 104-wide SVHCLU01 contract even when training an ablated
    # subspace; the explicit width is patched by pack_bundle().
    return int(feature_map.width) if feature_map is not None else DEFAULT_WIDTH


class ColumnMap(list):
    def __init__(self, columns, width):
        super().__init__(columns)
        self.width = int(width)


def pack_bundle(main_model, head_models, main_cuts, head_cut_values, columns, width):
    cmap = ColumnMap(columns, width)
    main_blob = pack_forest(b"SVHCLM01", main_model, main_cuts, cmap)
    blobs = [main_blob]
    for head, hcuts in zip(head_models, head_cut_values):
        blobs.append(pack_forest(b"SVHCLF01", head, hcuts, cmap))
    if len(blobs) != 1 + 7:
        fail("internal error: wrong forest count")
    outer = bytearray(struct.pack("<8sI", b"SVHCLU01", 1))
    for blob in blobs:
        outer.extend(struct.pack("<I", len(blob)))
        outer.extend(blob)
    output_bytes = bytes(outer) + hashlib.sha256(outer).digest()
    if len(output_bytes) > 65536:
        fail(f"serialized model {len(output_bytes)} bytes exceeds 64 KB (65536 B) budget")
    return output_bytes


def forest_stats(model, dim_names, feature_map=None, ctx=None):
    sizes = [len(tree.nodes) for (tree,) in model._predictors]
    counts = Counter()
    roots = Counter()
    total_splits = 0
    for (tree,) in model._predictors:
        for ni, node in enumerate(tree.nodes):
            if node["is_leaf"]:
                continue
            raw_idx = int(node["feature_idx"])
            idx = int(feature_map[raw_idx]) if feature_map is not None else raw_idx
            counts[idx] += 1
            if ni == 0:
                roots[idx] += 1
            total_splits += 1
    n_trees = len(sizes)
    total_nodes = int(sum(sizes))
    max_nodes = int(max(sizes)) if sizes else 0
    min_nodes = int(min(sizes)) if sizes else 0
    avg_nodes = float(total_nodes) / max(1, n_trees)
    branchless = (
        n_trees > 0
        and n_trees % 8 == 0
        and total_nodes >= 12 * n_trees
        and max_nodes <= 63
    )
    top = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:12]
    top_roots = sorted(roots.items(), key=lambda kv: (-kv[1], kv[0]))[:12]
    stats = {
        "n_trees": n_trees,
        "total_nodes": total_nodes,
        "max_nodes": max_nodes,
        "min_nodes": min_nodes,
        "avg_nodes": avg_nodes,
        "branchless_ready": bool(branchless),
        "total_splits": int(total_splits),
        "total_root_splits": int(sum(roots.values())),
        "top_features": [
            {"index": int(idx), "name": dim_names[idx], "splits": int(cnt)}
            for idx, cnt in top
        ],
        "top_root_features": [
            {"index": int(idx), "name": dim_names[idx], "splits": int(cnt)}
            for idx, cnt in top_roots
        ],
        "feature_splits": {
            dim_names[int(idx)]: int(cnt) for idx, cnt in sorted(counts.items())
        },
        "root_splits": {
            dim_names[int(idx)]: int(cnt) for idx, cnt in sorted(roots.items())
        },
    }
    if ctx is not None:
        stats["feature_groups"] = {
            name: ctx.group_count(counts, name) for name in sorted(ctx.feature_groups)
        }
    return stats, counts, roots


def running_equivalents():
    return None


def xray_and_gate_metrics(main_model, head_models, ctx, feature_map=None):
    model_list = [("main", main_model)] + [
        (f"head_{fam}", m) for fam, m in zip(ctx.families, head_models)
    ]
    forests = {}
    all_counts = []
    all_roots = []
    for fname, model in model_list:
        stats, counts, roots = forest_stats(model, ctx.dim_names, feature_map, ctx)
        forests[fname] = stats
        all_counts.append(counts)
        all_roots.append(roots)

    gates = {}
    failures = []

    branchless_failures = [
        fname for fname, st in forests.items() if not st["branchless_ready"]
    ]
    gates["branchless_8_of_8"] = len(branchless_failures) == 0
    if branchless_failures:
        failures.append(
            f"Compile & branchless gate failed for forests={branchless_failures}"
        )

    main_counts = all_counts[0]
    main_roots = all_roots[0]
    main_total = int(sum(main_counts.values()))
    if main_total <= 0:
        failures.append("stage-1 main forest produced no splits")
        main_total = 1
    root_total = int(sum(main_roots.values()))
    if root_total <= 0:
        root_total = 1

    first_order_names = [
        "cluster_mean_auth_presence",
        "cluster_mean_header_count_log",
        "cluster_volume_log",
        "cluster_iat_mean_log",
    ]
    second_order_names = [
        "cluster_mean_focus_loc_role",
        "cluster_mean_param_count_log",
        "cluster_mean_biz_content_io",
    ]
    first_order = {}
    for name in first_order_names:
        idx = ctx.req(name)
        cnt = int(main_counts.get(idx, 0))
        frac = cnt / main_total
        first_order[name] = {"index": idx, "splits": cnt, "fraction": frac}
        if frac > 0.08:
            failures.append(
                f"stage-1 anti-shortcut gate: {name} split fraction {frac:.4f} > 0.08"
            )
    second_order = {}
    for name in second_order_names:
        idx = ctx.req(name)
        cnt = int(main_counts.get(idx, 0))
        frac = cnt / main_total
        second_order[name] = {"index": idx, "splits": cnt, "fraction": frac}
        if frac > 0.105:
            failures.append(
                f"stage-1 anti-shortcut gate: {name} split fraction {frac:.4f} > 0.105"
            )
    gates["background_split_fractions"] = first_order
    gates["endpoint_shape_split_fractions"] = second_order

    bg_root_fractions = {}
    for name in ctx.bg_guard_dims:
        idx = ctx.req(name)
        cnt = int(main_roots.get(idx, 0))
        frac = cnt / root_total
        bg_root_fractions[name] = {
            "index": idx,
            "root_splits": cnt,
            "root_fraction": frac,
        }
        if frac > 0.25:
            failures.append(
                f"stage-1 anti-shortcut gate: BG_GUARD dim {name} root fraction "
                f"{frac:.4f} > 0.25 (root_splits={cnt}/{root_total})"
            )
    gates["stage1_bg_guard_root_fractions"] = bg_root_fractions

    peak_splits = ctx.group_count(main_counts, "peak_cue")
    spike_splits = ctx.group_count(main_counts, "spike_cue")
    parent_dev_splits = ctx.group_count(main_counts, "parent_dev")
    rel_splits = ctx.group_count(main_counts, "relational")
    timing_splits = ctx.group_count(main_counts, "timing")
    gates["peak_cue_splits"] = peak_splits
    gates["spike_cue_splits"] = spike_splits
    gates["peak_plus_spike_cue_splits"] = peak_splits + spike_splits
    gates["parent_dev_splits"] = parent_dev_splits
    gates["relational_timing_splits"] = rel_splits + timing_splits
    if peak_splits + spike_splits < 35:
        failures.append(
            f"stage-1 gate: PeakCue+SpikeCue splits {peak_splits + spike_splits} < 35"
        )
    if parent_dev_splits < 8:
        failures.append(
            f"stage-1 gate: ParentDev splits {parent_dev_splits} < 8"
        )
    if rel_splits + timing_splits < 50:
        failures.append(
            f"stage-1 gate: Relational+Timing splits {rel_splits + timing_splits} < 50"
        )

    def head_counts(family):
        return all_counts[family]

    def head_roots(family):
        return all_roots[family]

    resolved_aliases = {}

    def dim_count(counts, concept):
        idx, used = ctx.resolve(concept)
        resolved_aliases[concept] = used
        return int(counts.get(idx, 0))

    # Head 1: BlindProbe.
    c1 = head_counts(1)
    h1_splits = (
        ctx.group_count(c1, "peak_cue")
        + ctx.group_count(c1, "spike_cue")
        + ctx.group_count(c1, "jitter")
    )
    gates["head1_physics"] = {"peak_spike_jitter_splits": h1_splits}
    if h1_splits < 20:
        failures.append(f"head 1 physics gate: PeakCue+SpikeCue+Jitter {h1_splits} < 20")

    # Head 2: SequentialIDOR.
    c2 = head_counts(2)
    h2_seq = (
        dim_count(c2, "cluster_int_id_monotonicity")
        + dim_count(c2, "cluster_mean_dyn_slot_numeric")
        + dim_count(c2, "cluster_target_diversity")
    )
    h2_iat = dim_count(c2, "cluster_iat_mean_log")
    gates["head2_physics"] = {"sequential_splits": h2_seq, "iat_mean_splits": h2_iat}
    if h2_seq < 12:
        failures.append(f"head 2 physics gate: sequential splits {h2_seq} < 12")
    if not h2_seq > h2_iat:
        failures.append(
            f"head 2 physics gate: sequential splits {h2_seq} <= iat_mean {h2_iat}"
        )

    # Head 3: CredentialStuffing.
    c3 = head_counts(3)
    r3 = head_roots(3)
    resp_idx, resp_used = ctx.resolve("cluster_mean_resp_error_auth")
    resolved_aliases["resp_error_auth"] = resp_used
    h3_req = (
        dim_count(c3, "cluster_mean_biz_auth_sensitive")
        + dim_count(c3, "cluster_shared_ip_session_log")
        + dim_count(c3, "cluster_focus_val_diversity")
        + dim_count(c3, "cluster_mean_action_mutability")
    )
    h3_root_total = int(sum(r3.values()))
    resp_root_share = (
        float(r3.get(resp_idx, 0)) / float(h3_root_total) if h3_root_total else 0.0
    )
    gates["head3_physics"] = {
        "request_side_splits": h3_req,
        "resp_error_auth_root_share": resp_root_share,
    }
    if h3_req < 12:
        failures.append(f"head 3 physics gate: request-side splits {h3_req} < 12")
    if resp_root_share >= 0.65:
        failures.append(
            f"head 3 physics gate: resp_error_auth root share {resp_root_share:.4f} >= 0.65"
        )

    # Head 4: ReconScan.
    c4 = head_counts(4)
    biz_admin_splits = dim_count(c4, "biz_admin_debug")
    h4 = (
        dim_count(c4, "cluster_route_diversity")
        + dim_count(c4, "cluster_disp_endpoint_sketch")
        + biz_admin_splits
    )
    gates["head4_physics"] = {
        "recon_splits": h4,
        "biz_admin_debug_dim": resolved_aliases.get("biz_admin_debug"),
    }
    if h4 < 12:
        failures.append(f"head 4 physics gate: recon splits {h4} < 12")

    # Head 5: DistributedCampaign.
    c5 = head_counts(5)
    h5 = (
        dim_count(c5, "cluster_actor_spread_log")
        + ctx.group_count(c5, "state_view")
        + dim_count(c5, "cluster_parent_actor_share")
        + dim_count(c5, "cluster_disp_client_sketch")
    )
    gates["head5_physics"] = {"distributed_splits": h5}
    if h5 < 10:
        failures.append(f"head 5 physics gate: distributed splits {h5} < 10")

    # Head 6: AutomatedCadence.
    c6 = head_counts(6)
    h6 = ctx.group_count(c6, "timing")
    gates["head6_physics"] = {"c_timing_splits": h6}
    if h6 < 12:
        failures.append(f"head 6 physics gate: c_timing splits {h6} < 12")

    # Head 7: RareOutlierDiluted.
    c7 = head_counts(7)
    h7 = (
        ctx.group_count(c7, "spike_cue")
        + ctx.group_count(c7, "parent_dev")
        + dim_count(c7, "cluster_parent_req_share")
        + ctx.group_count(c7, "jitter")
    )
    gates["head7_physics"] = {"rare_diluted_splits": h7}
    if h7 < 18:
        failures.append(f"head 7 physics gate: rare/diluted splits {h7} < 18")

    if resolved_aliases:
        gates["resolved_dim_aliases"] = resolved_aliases

    xray = {"forests": forests, "gates": gates}
    return xray, failures


def fit_stage1(train_x, y_train, weights, monotonic_cols):
    model = HistGradientBoostingClassifier(
        max_iter=STAGE1_TREES,
        learning_rate=0.11,
        max_depth=6,
        max_leaf_nodes=17,
        min_samples_leaf=15,
        max_bins=128,
        max_features=0.55,
        l2_regularization=2.0,
        monotonic_cst=monotonic_cols,
        early_stopping=False,
        random_state=73,
    )
    model.fit(train_x, y_train, sample_weight=weights)
    if int(model.n_iter_) != STAGE1_TREES:
        fail(f"stage-1 model used {model.n_iter_} iterations want {STAGE1_TREES}")
    # Margin-scale calibration (temperature shrink); preserves ranking and
    # monotonicity while keeping the absolute escalation bands well-behaved.
    if STAGE1_MARGIN_SCALE != 1.0:
        model._baseline_prediction = (
            np.asarray(model._baseline_prediction) * STAGE1_MARGIN_SCALE
        )
        for (tree,) in model._predictors:
            for node in tree.nodes:
                if node["is_leaf"]:
                    node["value"] = float(node["value"]) * STAGE1_MARGIN_SCALE
    # King-Zeng log-odds prior intercept centering: 0.0 represents balanced
    # prior log-odds without altering tree-split Hessians or AUROC.
    model._baseline_prediction = np.asarray(model._baseline_prediction) + 0.53
    return model


def focus_mask_for_stage2(train, y_train, train_margins, cuts, group_meta):
    # Conditional trigger domain: positives OR benign rows that already reach
    # the review threshold, PLUS a deterministic 20% stratified anchor sample
    # of benign N2 / Twin_Blue hard-lookalike rows.
    neg_train = train_margins[y_train == 0]
    gray_cut = min(float(cuts[1]), float(np.percentile(neg_train, 98.2))) if len(neg_train) else float(cuts[1])
    trigger = (y_train == 1) | (train_margins >= gray_cut)
    gids = train["group_id"]
    metas = [meta_for(group_meta, int(gids[i])) for i in range(len(train))]
    hard_flags = np.fromiter(
        (is_hard_benign_meta(m) for m in metas), dtype=bool, count=len(train)
    )
    benign = y_train == 0
    anchor = np.zeros(len(train), dtype=bool)
    benign_pool = np.flatnonzero(benign & hard_flags)
    strata = defaultdict(list)
    for i in benign_pool:
        strata[benign_cohort_tag(metas[int(i)])].append(int(i))
    for tag in sorted(strata):
        pool = np.asarray(strata[tag], dtype=np.int64)
        k = max(1, int(round(0.20 * len(pool))))
        if k >= len(pool):
            take = pool
        else:
            seed = 20260608 + (zlib.crc32(tag.encode("utf-8")) & 0xFFFF)
            rng = np.random.default_rng(seed)
            take = rng.choice(pool, size=k, replace=False)
        anchor[np.sort(take)] = True
    focus = trigger | anchor
    return focus, anchor, hard_flags


def fit_stage2_heads(train, y_train, fam_train, focus_mask, train_x, families):
    x_focus = train_x[focus_mask]
    head_models = []
    for family in families:
        y_fam = (fam_train == family).astype(np.uint8)
        if len(np.unique(y_fam[focus_mask])) != 2:
            fail(f"focus training split cannot train family {family} head")
        head = HistGradientBoostingClassifier(
            max_iter=STAGE2_TREES,
            learning_rate=0.05,
            max_depth=5,
            max_leaf_nodes=9,
            min_samples_leaf=2,
            max_bins=64,
            max_features=0.55,
            l2_regularization=0.1,
            early_stopping=False,
            random_state=100 + int(family),
        )
        head.fit(x_focus, y_fam[focus_mask])
        if int(head.n_iter_) != STAGE2_TREES:
            fail(f"head {family} used {head.n_iter_} iterations want {STAGE2_TREES}")
        head_models.append(head)
    return head_models


def fit_once(parts, ctx, columns, weights, group_meta, dim_idx, enforce_xray):
    train = parts["train"]
    cal = parts["cal"]
    fam_list = ctx.families
    monotonic_cols = [ctx.monotonic_cst[c] for c in columns]

    train_x = train["x"][:, columns]
    cal_x = cal["x"][:, columns]
    main_model = fit_stage1(train_x, train["label"], weights, monotonic_cols)

    cal_margins = main_model.decision_function(cal_x)
    cuts, calibration_diag = calibrate_stage1_session_level(
        cal, cal_margins, group_meta, ctx.row_flags, ctx.views
    )
    train_margins = main_model.decision_function(train_x)

    focus_mask, anchor_mask, _ = focus_mask_for_stage2(
        train, train["label"], train_margins, cuts, group_meta
    )
    head_models = fit_stage2_heads(
        train, train["label"], train["family"], focus_mask, train_x, fam_list
    )
    head_cut_values = [head_cuts(h, cal_x, cal, fam) for h, fam in zip(head_models, fam_list)]

    xray, failures = xray_and_gate_metrics(main_model, head_models, ctx, columns)
    if enforce_xray and failures:
        fail("primary fit X-Ray gates failed:\n  " + "\n  ".join(failures))

    output_bytes = pack_bundle(
        main_model, head_models, cuts, head_cut_values, columns, ctx.width
    )
    return {
        "main_model": main_model,
        "head_models": head_models,
        "cuts": cuts,
        "head_cut_values": head_cut_values,
        "calibration_diag": calibration_diag,
        "xray": xray,
        "gate_failures": failures,
        "output_bytes": output_bytes,
        "columns": list(columns),
        "focus_mask": focus_mask,
        "anchor_mask": anchor_mask,
        "train_margins": train_margins,
        "cal_margins": cal_margins,
    }


def score_heads(head_models, part, columns):
    x = part["x"][:, columns]
    return np.stack([head.decision_function(x) for head in head_models], axis=1)


def evaluate_top1(head_models, part, columns, ctx):
    pos_mask = part["label"] == 1
    if not pos_mask.any():
        return None, {}
    scores = score_heads(head_models, part, columns)
    predicted = np.argmax(scores, axis=1) + 1
    true_family = part["family"].astype(np.int64)
    acc = float((predicted[pos_mask] == true_family[pos_mask]).mean())
    per = {}
    for family in ctx.families:
        mask = pos_mask & (true_family == family)
        n = int(mask.sum())
        correct = int((predicted[mask] == family).sum()) if n else 0
        per[str(family)] = {
            "n": n,
            "correct": correct,
            "accuracy": (correct / n) if n else None,
        }
    return acc, per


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


def benign_resolution_metrics(rows, margin, cut_benign, ctx):
    label = rows["label"]
    flags = rows["flags"]
    family = rows["family"]
    rf = ctx.row_flags
    may_bit = rf['may_resolve_benign']
    views = (flags.astype(np.int64) & rf['view_mask']) >> rf['view_shift']
    route_shape_view = ctx.views['route_shape']
    may = ((flags & may_bit) != 0) & (views == route_shape_view)
    neg = label == 0
    pos = label == 1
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


def row_quadrants(part, group_meta):
    gids = part["group_id"]
    return np.array(
        [str(meta_for(group_meta, int(gids[i])).get("quadrant", "")) for i in range(len(part))],
        dtype=object,
    )


def row_ops_twins(part, group_meta, labels):
    gids = part["group_id"]
    out = np.zeros(len(part), dtype=bool)
    for i in np.flatnonzero(labels == 0):
        if is_ops_or_twins_meta(meta_for(group_meta, int(gids[i]))):
            out[i] = True
    return out


def slice_masks(part, group_meta, ctx, quads=None):
    flags = part["flags"]
    labels = part["label"]
    counts = part["count"]
    rf = ctx.row_flags
    if quads is None:
        quads = row_quadrants(part, group_meta)
    req_only = (flags & rf["request_only"]) != 0
    pure = (flags & rf["pure_behavioral"]) != 0
    warm = (flags & rf["warm_table"]) != 0
    early = ((flags & rf["early_horizon"]) != 0) | (counts <= 6)
    ops_twins = (labels == 0) & row_ops_twins(part, group_meta, labels)
    return {
        "all": np.ones(len(part), dtype=bool),
        "request_only": req_only,
        "pure_behavioral": pure,
        "pure_behavioral_request_only": pure & req_only,
        "early_horizon": early,
        "warm_table": warm,
        "ops_and_twins_benign": ops_twins,
    }


def evaluate_slice(part, margins, pred_family, mask, cuts, ctx, quads=None):
    idx = np.flatnonzero(mask)
    if len(idx) == 0:
        empty_row = {
            "n": 0,
            "positives": 0,
            "negatives": 0,
            "stage1_review_recall": None,
            "stage1_block_recall": None,
            "stage2_top1_accuracy": None,
            "benign_block": 0,
            "benign_block_rate": None,
            "benign_review": 0,
            "benign_review_rate": None,
            "attack_auto_resolve": 0,
            "attack_below_benign": 0,
        }
        empty_sess = {
            "n": 0,
            "positives": 0,
            "negatives": 0,
            "stage1_review_recall": None,
            "stage1_block_recall": None,
            "stage2_top1_accuracy": None,
            "benign_block": 0,
            "benign_review": 0,
            "attack_auto_resolve": 0,
            "attack_below_benign": 0,
        }
        return {"rows": empty_row, "sessions": empty_sess}

    labels = part["label"][idx].astype(np.int64)
    fams = part["family"][idx].astype(np.int64)
    m = margins[idx]
    pred = pred_family[idx]
    flags = part["flags"][idx].astype(np.int64)
    gids = part["group_id"][idx]
    rf = ctx.row_flags
    may = (flags & rf["may_resolve_benign"]) != 0
    views = (flags & rf["view_mask"]) >> rf["view_shift"]
    route_shape_view = ctx.views["route_shape"]
    pos = labels == 1
    neg = labels == 0
    cb, cr, ck = cuts

    review_hit = m >= cr
    block_hit = m >= ck
    auto_resolve = (m <= cb) & may & (views == route_shape_view) & (m < cr)
    row_metrics = {
        "n": int(len(idx)),
        "positives": int(pos.sum()),
        "negatives": int(neg.sum()),
        "stage1_review_recall": (
            float(review_hit[pos].mean()) if pos.any() else None
        ),
        "stage1_block_recall": (
            float(block_hit[pos].mean()) if pos.any() else None
        ),
        "stage2_top1_accuracy": (
            float((pred[pos] == fams[pos]).mean()) if pos.any() else None
        ),
        "benign_block": int((neg & block_hit).sum()),
        "benign_block_rate": (
            float((neg & block_hit).sum() / int(neg.sum())) if neg.any() else None
        ),
        "benign_review": int((neg & review_hit).sum()),
        "benign_review_rate": (
            float((neg & review_hit).sum() / int(neg.sum())) if neg.any() else None
        ),
        "attack_auto_resolve": int((pos & auto_resolve).sum()),
        "attack_below_benign": int((pos & (m <= cb)).sum()),
    }

    # Session-level aggregation (max margin across selected rows).
    groups = defaultdict(list)
    for local_i, gid in enumerate(gids.tolist()):
        groups[int(gid)].append(local_i)
    sess_pos_n = sess_neg_n = 0
    sess_pos_review = sess_pos_block = sess_pos_top1 = 0
    sess_neg_block = sess_neg_review = 0
    sess_auto = sess_below = 0
    for local_indices in groups.values():
        li = np.asarray(local_indices, dtype=np.int64)
        lab = int(labels[li[0]])
        # Sessions are label-pure; guard against any malformed mixed group.
        if np.any(labels[li] != lab):
            lab = 1 if int(labels[li].max()) == 1 else 0
        sess_m = float(np.max(m[li]))
        is_pos = lab == 1
        if is_pos:
            sess_pos_n += 1
            if sess_m >= cr:
                sess_pos_review += 1
            if sess_m >= ck:
                sess_pos_block += 1
            best_local = li[int(np.argmax(m[li]))]
            if int(pred[best_local]) == int(fams[best_local]):
                sess_pos_top1 += 1
            if sess_m <= cb:
                sess_below += 1
                if np.any(may[li] & (views[li] == route_shape_view)):
                    sess_auto += 1
        else:
            sess_neg_n += 1
            if sess_m >= ck:
                sess_neg_block += 1
            if sess_m >= cr:
                sess_neg_review += 1
    sess_metrics = {
        "n": int(len(groups)),
        "positives": int(sess_pos_n),
        "negatives": int(sess_neg_n),
        "stage1_review_recall": (
            float(sess_pos_review / sess_pos_n) if sess_pos_n else None
        ),
        "stage1_block_recall": (
            float(sess_pos_block / sess_pos_n) if sess_pos_n else None
        ),
        "stage2_top1_accuracy": (
            float(sess_pos_top1 / sess_pos_n) if sess_pos_n else None
        ),
        "benign_block": int(sess_neg_block),
        "benign_review": int(sess_neg_review),
        "attack_auto_resolve": int(sess_auto),
        "attack_below_benign": int(sess_below),
    }
    return {"rows": row_metrics, "sessions": sess_metrics}


def evaluate_all_slices(part, margins, head_models, columns, cuts, ctx, group_meta):
    scores = score_heads(head_models, part, columns)
    pred_family = np.argmax(scores, axis=1) + 1
    quads = row_quadrants(part, group_meta)
    masks = slice_masks(part, group_meta, ctx, quads)
    out = {}
    for name, mask in masks.items():
        out[name] = evaluate_slice(part, margins, pred_family, mask, cuts, ctx, quads)
    return out, pred_family


def enforce_holdout_gates(val_slices, cf_slices):
    for split_name, slices in (("val", val_slices), ("cf_ood", cf_slices)):
        for sname, metrics in slices.items():
            rows = metrics["rows"]
            sess = metrics["sessions"]
            if rows["benign_block"] != 0:
                fail(
                    f"{split_name} slice {sname}: benign EscalateBlock rows="
                    f"{rows['benign_block']} != 0"
                )
            if sess["benign_block"] != 0:
                fail(
                    f"{split_name} slice {sname}: benign EscalateBlock sessions="
                    f"{sess['benign_block']} != 0"
                )
            if rows["attack_auto_resolve"] != 0:
                fail(
                    f"{split_name} slice {sname}: attack AutoResolveBenign rows="
                    f"{rows['attack_auto_resolve']} != 0"
                )
            if sess["attack_auto_resolve"] != 0:
                fail(
                    f"{split_name} slice {sname}: attack AutoResolveBenign sessions="
                    f"{sess['attack_auto_resolve']} != 0"
                )
    for sname in ("request_only", "pure_behavioral"):
        rows = val_slices[sname]["rows"]
        recall = rows["stage1_review_recall"]
        top1 = rows["stage2_top1_accuracy"]
        if recall is None or recall < 0.92:
            fail(
                f"val slice {sname}: stage1 review recall={recall} < 0.92"
            )
        if top1 is None or top1 < 0.88:
            fail(
                f"val slice {sname}: stage2 top1 accuracy={top1} < 0.88"
            )


def batch_actions(margins, parts, cuts, head_models, ctx, columns):
    actions = np.zeros(len(margins), dtype=np.uint8)
    top_fams = np.zeros(len(margins), dtype=np.uint8)
    fam_margins = np.zeros(len(margins), dtype=np.float64)
    flags = np.concatenate([p["flags"] for p in parts])
    rf = ctx.row_flags
    views = ((flags & rf["view_mask"]) >> rf["view_shift"]).astype(np.uint8)
    may = (flags & rf["may_resolve_benign"]) != 0
    route_view = ctx.views["route_shape"]
    cb, cr, ck = cuts
    actions[margins >= ck] = 3
    actions[(margins >= cr) & (margins < ck)] = 2
    actions[(margins <= cb) & may & (views == route_view) & (margins < cr)] = 1
    review = margins >= cr
    if review.any():
        x = np.concatenate([p["x"] for p in parts])[:, columns]
        scores = np.stack([head.decision_function(x) for head in head_models], axis=1)
        best = np.argmax(scores, axis=1)
        top_fams[review] = (best[review] + 1).astype(np.uint8)
        fam_margins[review] = scores[review, best[review]]
    return actions, top_fams, fam_margins, views, may


def write_golden(path, parts, margins, cuts, head_models, ctx, columns):
    flags = np.concatenate([p["flags"] for p in parts])
    labels = np.concatenate([p["label"] for p in parts])
    family = np.concatenate([p["family"] for p in parts])
    splits = np.concatenate([p["split"] for p in parts])
    x = np.concatenate([p["x"] for p in parts])
    actions, top_fams, fam_margins, views, may = batch_actions(
        margins, parts, cuts, head_models, ctx, columns
    )
    strata = {}
    for i in range(len(x)):
        key = (int(splits[i]), int(labels[i]), int(family[i]))
        strata.setdefault(key, []).append(i)
    keys = sorted(strata)
    total_avail = sum(len(v) for v in strata.values())
    if total_avail < GOLDEN_ROWS:
        fail(
            f"golden export needs {GOLDEN_ROWS} rows from Val+CF-OOD, "
            f"only have {total_avail}"
        )
    quotas = {k: 0 for k in keys}
    remaining = GOLDEN_ROWS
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
        fail(f"unable to select {GOLDEN_ROWS} stratified golden rows")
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
    chosen = chosen[:GOLDEN_ROWS]
    buf = bytearray()
    for i in chosen:
        buf.extend(
            struct.pack(
                f"<{ctx.width}fBBBB4xdd",
                *[float(v) for v in x[i]],
                int(views[i]),
                1 if may[i] else 0,
                int(actions[i]),
                int(top_fams[i]),
                float(margins[i]),
                float(fam_margins[i]),
            )
        )
    golden_bytes = int(ctx.schema_golden_bytes) if hasattr(ctx, "schema_golden_bytes") else 440
    if len(buf) != GOLDEN_ROWS * golden_bytes:
        fail(f"golden export internal size mismatch: {len(buf)}")
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(bytes(buf))
    return {
        "path": str(path),
        "rows": GOLDEN_ROWS,
        "bytes": len(buf),
        "sha256": sha256_bytes(buf),
    }


def main_columns(ctx):
    # Clean deterministic schema order (all active columns kept);
    # max_features subsampling handles feature diversification.
    return list(range(ctx.active))


def build_ablation_columns(ctx, base_columns, groups):
    drop_set = set()
    for g in groups:
        drop_set.update(ctx.group_indices(g))
    columns = [c for c in base_columns if c not in drop_set]
    return columns, sorted(drop_set)


def build_slice_summary(slices):
    summary = {}
    for name, metrics in slices.items():
        rows = metrics["rows"]
        sess = metrics["sessions"]
        summary[name] = {
            "rows": rows,
            "sessions": sess,
        }
    return summary


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("data_dir", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--report", type=Path, default=None)
    p.add_argument("--golden", type=Path, default=None)
    p.add_argument("--ablate", action="store_true", help="write subspace ablations")
    p.add_argument("--receipt", type=Path, default=None, help="write provenance receipt JSON")
    p.add_argument("--verify-receipt", type=Path, default=None, help="verify model SHA against receipt")
    args = p.parse_args()

    schema_path = args.data_dir / "schema.json"
    clusters_path = args.data_dir / "clusters.bin"
    if not schema_path.is_file():
        fail(f"missing {schema_path}")
    if not clusters_path.is_file():
        fail(f"missing {clusters_path}")
    schema_bytes = schema_path.read_bytes()
    schema = json.loads(schema_bytes)
    ctx = DimCtx(schema)
    ctx.schema_golden_bytes = int(schema.get("golden_bytes", GOLDEN_ROWS and 440))
    row_dtype = make_row_dtype(ctx.width)
    if clusters_path.stat().st_size == 0 or clusters_path.stat().st_size % row_dtype.itemsize:
        fail(
            f"truncated or empty {clusters_path} "
            f"(row size {row_dtype.itemsize})"
        )
    rows = np.fromfile(clusters_path, dtype=row_dtype)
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

    group_meta = load_group_meta(args.data_dir)
    splits_map = ctx.splits
    split_names = ["train", "cal", "val", "cf_ood"]
    parts = {}
    for name in split_names:
        split_id = splits_map.get(name)
        if split_id is None:
            fail(f"schema.json missing split {name}")
        parts[name] = rows[rows["split"] == split_id].copy()
        if len(parts[name]) == 0:
            fail(f"clusters.bin lacks {name} (split {split_id}) rows")

    purged = purge_cross_split_leakage(parts, ctx)
    validate_all_parts(parts, ctx)

    train, cal, val, cf = parts["train"], parts["cal"], parts["val"], parts["cf_ood"]

    dim_idx = {
        "resp_error_auth": ctx.req("cluster_mean_resp_error_auth"),
        "auth_presence": ctx.req("cluster_mean_auth_presence"),
    }
    weights = compute_causal_cohort_weights(train, group_meta, ctx.row_flags, dim_idx)

    columns_main = main_columns(ctx)
    fit = fit_once(parts, ctx, columns_main, weights, group_meta, dim_idx, True)
    main_model = fit["main_model"]
    head_models = fit["head_models"]
    cuts = fit["cuts"]
    output_bytes = fit["output_bytes"]
    xray = fit["xray"]

    val_margins = main_model.decision_function(val["x"][:, columns_main])
    cf_margins = main_model.decision_function(cf["x"][:, columns_main])
    val_stage1_metrics = score_metrics(val["label"], val_margins, cuts)
    val_benign_metrics = benign_resolution_metrics(val, val_margins, cuts[0], ctx)
    cf_stage1_metrics = score_metrics(cf["label"], cf_margins, cuts)
    cf_benign_metrics = benign_resolution_metrics(cf, cf_margins, cuts[0], ctx)
    val_top1, val_per_family = evaluate_top1(head_models, val, columns_main, ctx)
    cf_top1, cf_per_family = evaluate_top1(head_models, cf, columns_main, ctx)

    val_slices, val_pred_family = evaluate_all_slices(
        val, val_margins, head_models, columns_main, cuts, ctx, group_meta
    )
    cf_slices, cf_pred_family = evaluate_all_slices(
        cf, cf_margins, head_models, columns_main, cuts, ctx, group_meta
    )
    train_slices, _ = evaluate_all_slices(
        train, fit["train_margins"], head_models, columns_main, cuts, ctx, group_meta
    )
    cal_slices, _ = evaluate_all_slices(
        cal, fit["cal_margins"], head_models, columns_main, cuts, ctx, group_meta
    )
    enforce_holdout_gates(val_slices, cf_slices)
    for split_name, slices in (
        ("train", train_slices),
        ("cal", cal_slices),
        ("val", val_slices),
        ("cf_ood", cf_slices),
    ):
        for sname, metrics in slices.items():
            if metrics["rows"]["attack_auto_resolve"] != 0:
                fail(
                    f"{split_name} slice {sname}: attack AutoResolveBenign rows="
                    f"{metrics['rows']['attack_auto_resolve']} != 0"
                )
            if metrics["sessions"]["attack_auto_resolve"] != 0:
                fail(
                    f"{split_name} slice {sname}: attack AutoResolveBenign sessions="
                    f"{metrics['sessions']['attack_auto_resolve']} != 0"
                )

    # Additional legacy overall gates.
    if val_stage1_metrics["auroc"] is None or val_stage1_metrics["auroc"] < 0.985:
        fail(f"held-out validation stage-1 auroc={val_stage1_metrics['auroc']} < 0.985")
    if val_stage1_metrics["block"]["fp"] != 0:
        fail(
            f"held-out validation block false positives="
            f"{val_stage1_metrics['block']['fp']} != 0"
        )
    if val_benign_metrics["attack_exemptions_may_resolve"] != 0:
        fail(
            "held-out validation attack_exemptions_may_resolve="
            f"{val_benign_metrics['attack_exemptions_may_resolve']} != 0"
        )
    if val_top1 is None or val_top1 < 0.91:
        fail(f"held-out validation top1_accuracy={val_top1} < 0.91")
    if cf_stage1_metrics["block"]["fp"] != 0:
        fail(
            f"cf-ood block false positives={cf_stage1_metrics['block']['fp']} != 0"
        )
    if cf_benign_metrics["attack_exemptions_may_resolve"] != 0:
        fail(
            "cf-ood attack_exemptions_may_resolve="
            f"{cf_benign_metrics['attack_exemptions_may_resolve']} != 0"
        )
    cf_review_recall = float(
        ((cf["label"] == 1) & (cf_margins >= cuts[1])).sum()
        / max(1, int((cf["label"] == 1).sum()))
    )
    if cf_top1 is None or cf_top1 < 0.88:
        fail(f"cf-ood stage-2 top1 family accuracy={cf_top1} < 0.88")

    # Combined Val + CF-OOD request-only helper summary (legacy shape).
    ro_parts = []
    for part, margins in ((val, val_margins), (cf, cf_margins)):
        mask = (part["flags"] & ctx.row_flags["request_only"]) != 0
        if mask.any():
            ro_parts.append((part[mask], margins[mask]))
    if ro_parts:
        ro_x = np.concatenate([p[0]["x"] for p in ro_parts])
        ro_label = np.concatenate([p[0]["label"] for p in ro_parts])
        ro_family = np.concatenate([p[0]["family"] for p in ro_parts])
        ro_margin = np.concatenate([p[1] for p in ro_parts])
        ro_pos = ro_label == 1
        ro_neg = ro_label == 0
        ro_review_recall = float(
            (ro_pos & (ro_margin >= cuts[1])).sum() / max(1, int(ro_pos.sum()))
        )
        ro_block_fp = int((ro_neg & (ro_margin >= cuts[2])).sum())
        ro_scores = np.stack(
            [head.decision_function(ro_x[:, columns_main]) for head in head_models],
            axis=1,
        )
        ro_pred = np.argmax(ro_scores, axis=1) + 1
        ro_top1 = (
            float((ro_pred[ro_pos] == ro_family[ro_pos]).mean()) if ro_pos.any() else None
        )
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

    # Background-permutation knockout gate on Val.
    perm_x = val["x"][:, columns_main].copy()
    prng = np.random.default_rng(42)
    for name in [
        "cluster_mean_auth_presence",
        "cluster_mean_header_count_log",
        "cluster_mean_resp_error_auth",
        "cluster_volume_log",
        "cluster_iat_mean_log",
    ]:
        idx = ctx.req(name)
        col_pos = columns_main.index(idx)
        perm_x[:, col_pos] = perm_x[prng.permutation(len(perm_x)), col_pos]
    perm_margins = main_model.decision_function(perm_x)
    perm_auroc = float(roc_auc_score(val["label"], perm_margins))
    if perm_auroc < 0.93:
        fail(f"background-permutation knockout auroc={perm_auroc} < 0.93")

    # Write model and diagnostics now that every gate has passed.
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(output_bytes)
    output_sha = sha256_bytes(output_bytes)

    golden_meta = None
    if args.golden is not None:
        golden_meta = write_golden(
            args.golden,
            [val, cf],
            np.concatenate([val_margins, cf_margins]),
            cuts,
            head_models,
            ctx,
            columns_main,
        )

    schema_sha = sha256_bytes(schema_bytes)
    clusters_sha = sha256_file(clusters_path)
    slice_summary = {
        "val": {k: v["rows"] for k, v in val_slices.items()},
        "cf_ood": {k: v["rows"] for k, v in cf_slices.items()},
    }
    report = {
        "sklearn": sklearn.__version__,
        "numpy": np.__version__,
        "input_sha256": clusters_sha,
        "schema_sha256": schema_sha,
        "output": str(args.output),
        "output_bytes": len(output_bytes),
        "output_sha256": output_sha,
        "schema": {
            "width": ctx.width,
            "active_width": ctx.active,
            "dims": len(ctx.dims),
            "families": len(ctx.families),
            "monotonic_constraints": int(
                sum(1 for v in ctx.monotonic_cst if v != 0)
            ),
            "row_flags": dict(ctx.row_flags),
            "views": dict(ctx.views),
            "feature_groups": dict(ctx.feature_groups),
            "background_guard_dims": list(ctx.bg_guard_dims),
        },
        "partitions": {
            "counts": [
                np.bincount(part["label"], minlength=2).tolist()
                for part in (train, cal, val, cf)
            ],
            "attack_families": [
                {
                    str(f): int(((part["label"] == 1) & (part["family"] == f)).sum())
                    for f in ctx.families
                }
                for part in (train, cal, val, cf)
            ],
            "split_names": ["train", "cal", "val", "cf_ood"],
            "purged": {
                "cal": {
                    "sessions": purged["cal"]["sessions"],
                    "rows": purged["cal"]["rows"],
                    "group_ids": purged["cal"]["group_ids"],
                },
                "train": {
                    "sessions": purged["train"]["sessions"],
                    "rows": purged["train"]["rows"],
                    "group_ids": purged["train"]["group_ids"],
                },
            },
            "purged_groups": sorted(
                set(purged["cal"]["group_ids"]) | set(purged["train"]["group_ids"])
            ),
        },
        "xray": xray,
        "stage1": {
            "iterations": int(main_model.n_iter_),
            "max_tree_nodes": int(max(len(tree.nodes) for (tree,) in main_model._predictors)),
            "cuts": {
                "cut_benign": cuts[0],
                "cut_review": cuts[1],
                "cut_block": cuts[2],
            },
            "calibration": fit["calibration_diag"],
            "cliff_warning": bool(fit["calibration_diag"]["cliff_warning"]),
            "train": score_metrics(train["label"], fit["train_margins"], cuts),
            "calibration_metrics": score_metrics(cal["label"], fit["cal_margins"], cuts),
            "validation": val_stage1_metrics,
            "cf_ood": cf_stage1_metrics,
            "benign_resolution": {
                "calibration": benign_resolution_metrics(
                    cal, fit["cal_margins"], cuts[0], ctx
                ),
                "validation": val_benign_metrics,
                "cf_ood": cf_benign_metrics,
            },
            "cf_ood_review_recall": cf_review_recall,
            "background_permuted_auroc": perm_auroc,
            "margin_scale": STAGE1_MARGIN_SCALE,
            "weights": {
                "mean": float(weights.mean()),
                "min": float(weights.min()),
                "max": float(weights.max()),
            },
        },
        "stage2": {
            "iterations": [int(head.n_iter_) for head in head_models],
            "max_tree_nodes": [
                int(max(len(tree.nodes) for (tree,) in head._predictors))
                for head in head_models
            ],
            "head_cuts": [
                {"weak": c[0], "decision": c[1], "high": c[2]}
                for c in fit["head_cut_values"]
            ],
            "focus_rows": int(fit["focus_mask"].sum()),
            "anchor_rows": int(fit["anchor_mask"].sum()),
            "train_rows": int(len(train)),
            "validation_top1_family_accuracy": val_top1,
            "validation_per_family": val_per_family,
            "cf_ood_top1_family_accuracy": cf_top1,
            "cf_ood_per_family": cf_per_family,
        },
        "request_only_slice": ro_metrics,
        "multi_slice": {
            "val": build_slice_summary(val_slices),
            "cf_ood": build_slice_summary(cf_slices),
        },
    }
    report_path = args.report or args.output.with_name(args.output.name + ".report.json")
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2) + "\n")

    receipt_doc = {
        "schema_sha256": schema_sha,
        "clusters_sha256": clusters_sha,
        "numpy": np.__version__,
        "sklearn": sklearn.__version__,
        "model_sha256": output_sha,
        "model_bytes": len(output_bytes),
        "cuts": {
            "cut_benign": cuts[0],
            "cut_review": cuts[1],
            "cut_block": cuts[2],
        },
        "slice_summary": slice_summary,
    }
    if args.receipt is not None:
        args.receipt.parent.mkdir(parents=True, exist_ok=True)
        args.receipt.write_text(
            json.dumps(receipt_doc, indent=2, sort_keys=True) + "\n"
        )
    if args.verify_receipt is not None:
        if not args.verify_receipt.is_file():
            fail(f"missing receipt {args.verify_receipt}")
        expected = json.loads(args.verify_receipt.read_text())
        want_sha = str(expected.get("model_sha256", ""))
        if not want_sha:
            fail(f"receipt {args.verify_receipt} missing model_sha256")
        if want_sha.lower() != output_sha.lower():
            fail(
                f"receipt verification failed: model_sha256={output_sha} "
                f"!= receipt {want_sha}"
            )
        print(
            f"[RECEIPT VERIFIED] model_sha256={output_sha}",
            flush=True,
        )

    ablation_meta = None
    if args.ablate:
        abl_dir = args.output.parent / "ablations"
        abl_dir.mkdir(parents=True, exist_ok=True)
        baseline_summary = {
            "output": str(args.output),
            "bytes": len(output_bytes),
            "sha256": output_sha,
            "cuts": {
                "cut_benign": cuts[0],
                "cut_review": cuts[1],
                "cut_block": cuts[2],
            },
            "gate_failures": fit["gate_failures"],
            "xray_gates": xray["gates"],
            "val_slices": {
                k: v["rows"] for k, v in val_slices.items()
            },
            "cf_ood_slices": {
                k: v["rows"] for k, v in cf_slices.items()
            },
        }
        variants = {}
        for variant_name, groups in ABLATION_VARIANTS:
            columns, dropped = build_ablation_columns(ctx, columns_main, groups)
            if not columns:
                fail(f"ablation {variant_name} dropped every feature column")
            abl_fit = fit_once(
                parts,
                ctx,
                columns,
                weights,
                group_meta,
                dim_idx,
                enforce_xray=False,
            )
            abl_dir_path = abl_dir / f"{variant_name}.svhf"
            abl_dir_path.write_bytes(abl_fit["output_bytes"])
            abl_val_margins = abl_fit["main_model"].decision_function(
                val["x"][:, columns]
            )
            abl_cf_margins = abl_fit["main_model"].decision_function(
                cf["x"][:, columns]
            )
            abl_val_slices, _ = evaluate_all_slices(
                val,
                abl_val_margins,
                abl_fit["head_models"],
                columns,
                abl_fit["cuts"],
                ctx,
                group_meta,
            )
            abl_cf_slices, _ = evaluate_all_slices(
                cf,
                abl_cf_margins,
                abl_fit["head_models"],
                columns,
                abl_fit["cuts"],
                ctx,
                group_meta,
            )
            variants[variant_name] = {
                "name": variant_name,
                "dropped_groups": list(groups),
                "dropped_columns": dropped,
                "columns": columns,
                "output": str(abl_dir_path),
                "bytes": len(abl_fit["output_bytes"]),
                "sha256": sha256_bytes(abl_fit["output_bytes"]),
                "cuts": {
                    "cut_benign": abl_fit["cuts"][0],
                    "cut_review": abl_fit["cuts"][1],
                    "cut_block": abl_fit["cuts"][2],
                },
                "gate_failures": abl_fit["gate_failures"],
                "xray_gates": abl_fit["xray"]["gates"],
                "xray_forests": abl_fit["xray"]["forests"],
                "val_slices": {k: v["rows"] for k, v in abl_val_slices.items()},
                "cf_ood_slices": {k: v["rows"] for k, v in abl_cf_slices.items()},
            }
        ablation_meta = {
            "baseline": baseline_summary,
            "variants": variants,
        }
        abl_json = abl_dir / "ablation.json"
        abl_json.write_text(json.dumps(ablation_meta, indent=2) + "\n")
        print(f"wrote ablation suite to {abl_dir}", flush=True)

    print(
        f"wrote {args.output} ({len(output_bytes)} bytes sha256={output_sha[:16]}...) "
        f"cuts={cuts} val_top1={val_top1} cf_top1={cf_top1} "
        f"val_auroc={val_stage1_metrics['auroc']} cf_review_recall={cf_review_recall} "
        f"ro_recall={ro_review_recall} perm_auroc={perm_auroc} "
        f"purged_train={purged['train']['sessions']}/{purged['train']['rows']} "
        f"purged_cal={purged['cal']['sessions']}/{purged['cal']['rows']} "
        f"report={report_path}",
        flush=True,
    )


if __name__ == "__main__":
    main()
