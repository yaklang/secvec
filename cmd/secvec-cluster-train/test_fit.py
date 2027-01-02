"""Unit tests for the schema-driven state cluster trainer (fit.py)."""

import contextlib
import hashlib
import importlib.util
import io
import struct
import unittest
from pathlib import Path

import numpy as np

FIT_PATH = Path(__file__).with_name("fit.py")
SPEC = importlib.util.spec_from_file_location("cluster_train_fit", FIT_PATH)
fit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fit)


def make_ctx(width=8, active=4):
    schema = {
        "width": width,
        "active_width": active,
        "row_bytes": 16 + 4 * width,
        "golden_bytes": 440,
        "splits": {"train": 0, "cal": 1, "val": 2, "cf_ood": 3},
        "row_flags": dict(fit.DEFAULT_ROW_FLAGS),
        "views": {"actor": 0, "route_shape": 1, "campaign": 2},
        "feature_groups": {
            "peak_cue": {"start": 0, "end": 1},
            "spike_cue": {"start": 2, "end": 3},
        },
        "background_guard_dims": [],
        "dims": [
            {"Index": i, "Name": f"dim_{i}", "Monotonic": 0}
            for i in range(width)
        ],
        "families": [
            {"index": i, "name": f"family_{i}", "signal_flag": 1 << i}
            for i in range(1, 8)
        ],
    }
    return fit.DimCtx(schema)


def make_rows(ctx, specs):
    dtype = fit.make_row_dtype(ctx.width)
    rows = np.zeros(len(specs), dtype=dtype)
    for i, spec in enumerate(specs):
        rows["split"][i] = spec.get("split", 0)
        rows["label"][i] = spec.get("label", 0)
        rows["family"][i] = spec.get("family", 0)
        rows["flags"][i] = spec.get("flags", 0)
        rows["count"][i] = spec.get("count", 1)
        rows["group_id"][i] = spec.get("group_id", 1)
        vec = spec.get("x", [])
        for j, v in enumerate(vec[: ctx.width]):
            rows["x"][i, j] = v
    return rows


class FitPipelineTests(unittest.TestCase):
    def test_reverse_order_whole_session_purge(self):
        ctx = make_ctx(width=8, active=4)
        val = make_rows(ctx, [{"split": 2, "label": 1, "family": 1, "group_id": 100, "x": [1, 0, 0, 0]}])
        cf = make_rows(ctx, [{"split": 3, "label": 1, "family": 2, "group_id": 200, "x": [2, 0, 0, 0]}])
        cal = make_rows(
            ctx,
            [
                {"split": 1, "label": 0, "family": 0, "group_id": 300, "x": [1, 0, 0, 0]},
                {"split": 1, "label": 0, "family": 0, "group_id": 300, "x": [9, 0, 0, 0]},
                {"split": 1, "label": 0, "family": 0, "group_id": 301, "x": [3, 0, 0, 0]},
            ],
        )
        train = make_rows(
            ctx,
            [
                {"split": 0, "label": 1, "family": 1, "group_id": 400, "x": [2, 0, 0, 0]},
                {"split": 0, "label": 1, "family": 2, "group_id": 401, "x": [3, 0, 0, 0]},
                {"split": 0, "label": 1, "family": 3, "group_id": 402, "x": [4, 0, 0, 0]},
            ],
        )
        parts = {"train": train, "cal": cal, "val": val, "cf_ood": cf}
        purged = fit.purge_cross_split_leakage(parts, ctx)

        self.assertEqual({int(g) for g in parts["cal"]["group_id"]}, {301})
        self.assertEqual({int(g) for g in parts["train"]["group_id"]}, {402})
        self.assertEqual([int(g) for g in parts["val"]["group_id"]], [100])
        self.assertEqual([int(g) for g in parts["cf_ood"]["group_id"]], [200])
        self.assertEqual(purged["cal"]["sessions"], 1)
        self.assertEqual(purged["cal"]["rows"], 2)
        self.assertEqual(purged["train"]["sessions"], 2)
        self.assertEqual(purged["train"]["rows"], 2)

    def test_causal_early_horizon_and_template_power_weighting(self):
        ctx = make_ctx(width=8, active=4)
        early_bit = ctx.row_flags["early_horizon"]
        specs = []
        # g1: 4 rows, first early. g2: 16 late rows. Same template => factor 1.
        specs.append({"label": 1, "family": 1, "group_id": 1, "count": 2, "flags": early_bit})
        for _ in range(3):
            specs.append({"label": 1, "family": 1, "group_id": 1, "count": 128, "flags": 0})
        for _ in range(16):
            specs.append({"label": 1, "family": 1, "group_id": 2, "count": 128, "flags": 0, "x": [1, 0, 0, 0]})
        rows = make_rows(ctx, specs)
        meta = {
            1: {"group_id": 1, "template_group": "same", "quadrant": "P1"},
            2: {"group_id": 2, "template_group": "same", "quadrant": "P1"},
        }
        w = fit.compute_causal_cohort_weights(rows, meta, ctx.row_flags)
        early_w = w[0]
        late_weights = w[1:4]
        self.assertGreater(early_w, float(np.max(late_weights)))
        self.assertTrue(np.all(late_weights > 0))

        g1_mask = rows["group_id"] == 1
        g2_mask = rows["group_id"] == 2
        mass1 = float(w[g1_mask].sum())
        mass2 = float(w[g2_mask].sum())
        # Base masses are 1 + 0.25*log2(4) = 1.5 and 1 + 0.25*log2(16) = 2.0.
        self.assertAlmostEqual(mass2 / mass1, 2.0 / 1.5, places=6)
        self.assertLess(mass2 / mass1, 16.0 / 4.0)

        # Template_group power=0.5 mass capping: 4 sessions vs 1 session => sqrt(1/4)=0.5.
        tspecs = []
        for gid in (10, 11, 12, 13):
            tspecs.append({"label": 1, "family": 2, "group_id": gid, "count": 10, "flags": 0})
        tspecs.append({"label": 1, "family": 2, "group_id": 14, "count": 10, "flags": 0})
        trows = make_rows(ctx, tspecs)
        tmeta = {gid: {"group_id": gid, "template_group": "over", "quadrant": "P1"} for gid in (10, 11, 12, 13)}
        tmeta[14] = {"group_id": 14, "template_group": "under", "quadrant": "P1"}
        tw = fit.compute_causal_cohort_weights(trows, tmeta, ctx.row_flags)
        over_mean = float(tw[:4].mean())
        under_mean = float(tw[4])
        self.assertAlmostEqual(over_mean / under_mean, 0.5, places=6)

    def test_session_level_calibration_and_cliff_warning(self):
        ctx = make_ctx(width=8, active=4)
        may_bit = ctx.row_flags["may_resolve_benign"]
        rows = make_rows(
            ctx,
            [
                {"split": 1, "label": 0, "family": 0, "flags": may_bit, "group_id": 1},
                {"split": 1, "label": 0, "family": 0, "flags": 0, "group_id": 1},
                {"split": 1, "label": 0, "family": 0, "flags": may_bit, "group_id": 2},
                {"split": 1, "label": 0, "family": 0, "flags": may_bit, "group_id": 3},
                {"split": 1, "label": 1, "family": 1, "flags": 0, "group_id": 4},
                {"split": 1, "label": 1, "family": 2, "flags": may_bit, "group_id": 5},
                {"split": 1, "label": 1, "family": 3, "flags": 0, "group_id": 6},
            ],
        )
        margins = np.array([-3.0, 2.0, 0.5, 1.0, 0.8, 1.5, 3.0], dtype=np.float64)
        meta = {gid: {"group_id": gid, "session_group": f"sess_{gid}"} for gid in range(1, 7)}
        cuts, diag = fit.calibrate_stage1_session_level(rows, margins, meta, ctx.row_flags)
        cut_benign, cut_review, cut_block = cuts
        benign_max = float(margins[rows["label"] == 0].max())
        pos_min = float(margins[rows["label"] == 1].min())
        pos_may = margins[(rows["label"] == 1) & ((rows["flags"] & may_bit) != 0)]
        self.assertGreater(cut_block, benign_max)
        self.assertGreater(cut_block, 2.0)
        self.assertLess(cut_block - 0.55, benign_max + 1e-9)
        self.assertLess(cut_block, benign_max + 0.56)
        self.assertLess(cut_benign, pos_min - 0.15)
        self.assertLess(cut_benign, float(pos_may.min()) - 0.20)
        self.assertGreater(cut_review, cut_benign + 0.25)
        self.assertLess(cut_review, cut_block - 0.25)
        self.assertFalse(diag["cliff_warning"])
        self.assertEqual(len(diag["top_benign_sessions"]), 3)
        self.assertEqual(diag["top_benign_sessions"][0]["session_group"], "sess_1")
        self.assertAlmostEqual(diag["top_benign_sessions"][0]["max_margin"], 2.0)

        # Artificial single-session cliff: m0 - m2 > 2.5.
        cliff_rows = make_rows(
            ctx,
            [
                {"split": 1, "label": 0, "family": 0, "flags": may_bit, "group_id": 10},
                {"split": 1, "label": 0, "family": 0, "flags": may_bit, "group_id": 11},
                {"split": 1, "label": 0, "family": 0, "flags": may_bit, "group_id": 12},
                {"split": 1, "label": 1, "family": 1, "flags": 0, "group_id": 13},
            ],
        )
        cliff_margins = np.array([10.0, 1.0, 0.5, 12.0], dtype=np.float64)
        cliff_meta = {gid: {"group_id": gid, "session_group": f"cliff_{gid}"} for gid in (10, 11, 12, 13)}
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cuts2, diag2 = fit.calibrate_stage1_session_level(
                cliff_rows, cliff_margins, cliff_meta, ctx.row_flags
            )
        printed = buf.getvalue()
        self.assertIn("[CALIBRATION CLIFF WARNING]", printed)
        self.assertIn("cliff_10", printed)
        self.assertTrue(diag2["cliff_warning"])
        self.assertEqual(diag2["outlier_session_group"], "cliff_10")
        self.assertGreater(cuts2[2], 10.0)

    def test_column_remapped_export_frame_and_indices(self):
        node_dtype = np.dtype(
            [
                ("value", "<f8"),
                ("feature_idx", "<i8"),
                ("left", "<u4"),
                ("right", "<u4"),
                ("num_threshold", "<f8"),
                ("is_leaf", "u1"),
                ("is_categorical", "u1"),
            ]
        )
        nodes = np.zeros(3, dtype=node_dtype)
        nodes[0]["feature_idx"] = 0
        nodes[0]["left"] = 1
        nodes[0]["right"] = 2
        nodes[0]["num_threshold"] = 0.25
        nodes[1]["is_leaf"] = 1
        nodes[1]["value"] = 0.5
        nodes[2]["is_leaf"] = 1
        nodes[2]["value"] = -0.5

        class StubTree:
            pass

        tree = StubTree()
        tree.nodes = nodes

        class StubModel:
            _predictors = [(tree,)]
            n_iter_ = 1
            _baseline_prediction = np.array([[0.125]])

        columns = [5, 2, 9]
        blob = fit.pack_bundle(
            StubModel(),
            [StubModel() for _ in range(7)],
            (0.0, 1.0, 2.0),
            [(0.0, 1.0, 2.0)] * 7,
            columns,
            width=104,
        )
        self.assertEqual(blob[:8], b"SVHCLU01")
        self.assertEqual(struct.unpack_from("<I", blob, 8)[0], 1)
        self.assertEqual(blob[-32:], hashlib.sha256(blob[:-32]).digest())

        off = 12
        forest_count = 0
        while off < len(blob) - 32:
            blob_len = struct.unpack_from("<I", blob, off)[0]
            off += 4
            forest = blob[off : off + blob_len]
            off += blob_len
            forest_count += 1
            self.assertEqual(forest[-32:], hashlib.sha256(forest[:-32]).digest())
            magic = b"SVHCLM01" if forest_count == 1 else b"SVHCLF01"
            self.assertEqual(forest[:8], magic)
            self.assertEqual(struct.unpack_from("<H", forest, 8)[0], 104)
            self.assertEqual(struct.unpack_from("<H", forest, 10)[0], 1)
            node_count = forest[44]
            self.assertEqual(node_count, 3)
            self.assertEqual(forest[45], columns[0])
            self.assertLess(forest[45], 104)
            self.assertEqual(forest[45 + 11], 255)  # leaf sentinel
        self.assertEqual(forest_count, 8)
        self.assertEqual(off, len(blob) - 32)


if __name__ == "__main__":
    unittest.main()
