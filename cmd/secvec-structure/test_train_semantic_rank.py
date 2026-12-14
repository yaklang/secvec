"""Synthetic grants, grouped folds and lexical feature checks."""

import hashlib
import json
import unittest

import test_train_view_rank as fixture
from test_train_field_rank import HAS_ML

if HAS_ML:
    import numpy as np
    from threadpoolctl import threadpool_limits

    import train_semantic_rank as S
    import train_view_rank as V


@unittest.skipUnless(HAS_ML, "requires the offline training environment")
class SemanticTraining(unittest.TestCase):
    def setUp(self):
        fixture.ViewTraining.setUp(self)
        buf = np.zeros(len(self.rows), dtype=V.GRAM_ROW)
        for k in V.ROW.names:
            buf[k] = self.rows[k]
        self.rows = buf
        for i, row in enumerate(self.labels):
            fit = row["role"] == "fit"
            owner = int(row["group"])
            row.update(
                sample_id=str(i),
                partition="training" if fit else "calibration",
                label="attack" if row["y"] else "benign",
                supervision="reviewed" if fit else "reference",
                training_eligible=fit,
            )
            if fit:
                row.update(
                    family="test",
                    source_group="training",
                    template_group=str(owner),
                    content_type="rules" if owner % 3 == 1 else "unknown",
                    verified_equal=i != owner,
                )
                buf[i]["grams"][row["encoding"], 0] = row["y"]
        # A high-scoring benign alternative. A reference can change cuts
        # but must not change bit selection, standardization or tree fits.
        buf[-1]["views"]["x"][1, 279] = 1

    def read(self):
        self.path.write_bytes(b"SVSG0001" + self.rows.tobytes())
        self.manifest.write_text(
            "\n".join(map(json.dumps, self.labels)), encoding="utf-8"
        )
        return S.read_inputs(self.path, self.manifest)

    def test_grants(self):
        for idx, change in (
            (0, {"training_eligible": 1}),
            (0, {"supervision": "candidate"}),
            (0, {"partition": "validation"}),
            (1, {"label": "attack"}),
            (1, {"sample_id": "0"}),
            (240, {"verified_equal": False}),
            (240, {"content_type": "other"}),
            (240, {"fold": 1}),
            (241, {"sha256": "0" * 64}),
            (242, {"sample_id": "1"}),
            (242, {"training_eligible": True}),
            (242, {"partition": "validation"}),
            (242, {"label": "unknown"}),
            (243, {"supervision": "candidate"}),
            (243, {"fold": 0}),
        ):
            original = self.labels[idx]
            self.labels[idx] = {**original, **change}
            with self.subTest(idx=idx, change=change), self.assertRaises(ValueError):
                self.read()
            self.labels[idx] = original
        del self.labels[0]["training_eligible"]
        with self.assertRaises(ValueError):
            self.read()

    def test_input_integrity(self):
        self.read()
        manifest = self.manifest.read_text(encoding="utf-8")
        self.manifest.write_text(
            manifest.replace("{", '{"label":"benign",', 1), encoding="utf-8"
        )
        with self.assertRaisesRegex(ValueError, "duplicate property"):
            S.read_inputs(self.path, self.manifest)
        self.rows["grams"][240, 1, 0] ^= 1
        with self.assertRaisesRegex(ValueError, "sketch"):
            self.read()

    def test_balanced_parents(self):
        for i, r in enumerate(self.labels[:240]):
            if i and r["y"]:
                r["family"] = "second"
        self.read()
        parents = []
        data, _ = S.read_inputs(self.path, self.manifest, parents=parents)
        self.assertEqual(len(parents), 240)
        indices = np.array([0, 1, 2, 3, 6])
        w = S.fold_weights(parents, indices, "family", 0, 0.2)
        np.testing.assert_allclose(w, [0.5, 2, 2, 0.25, 0.25])
        # Changing the mix in the excluded fold cannot change the weights.
        parents[9]["family"] = "test"
        np.testing.assert_array_equal(
            w, S.fold_weights(parents, indices, "family", 0, 0.2)
        )
        with threadpool_limits(limits=1):
            model, stats = S.train(
                data, [12, 71, 86], parents=parents, balance="source"
            )
        self.assertEqual(stats["balance"], "source")
        self.assertEqual(model[:8], S.MAGIC)
        for kw in (
            {"balance": "family"},
            {"balance": "invalid"},
            {"power": np.nan},
            {"parents": parents[1:]},
            {"parents": [parents[1], parents[0], *parents[2:]]},
            {"parents": parents + self.labels[240:241]},
        ):
            with self.subTest(keys=list(kw)), self.assertRaises(ValueError):
                S.train(data, [12, 71, 86], **kw)

    def test_training(self):
        self.assertEqual(V.GRAM_ROW.itemsize, 11480 + 7 * 512)
        data, counts = self.read()
        x, b, y, rules, fold, ref = data
        self.assertEqual((counts["parents"], counts["observations"]), (240, 242))
        self.assertEqual(x.shape, (243, len(S.LANG)))
        self.assertEqual(b.shape, (243, 512))
        self.assertEqual((y.sum(), rules.sum(), len(fold)), (80, 80, 240))
        self.assertEqual(ref.tolist(), [242] * 3)
        self.assertEqual(S.select_bits(b[:240], y)[0], 0)
        for seeds in ([], [12, 12, 3], [1, 2], [-1, 12, 3]):
            with self.assertRaises(ValueError):
                S.train(data, seeds)
        with threadpool_limits(limits=1):
            model, stats = S.train(data, [12, 71, 86])
            self.rows["grams"][-2:, :, 400:] = 255
            other, _ = S.train(self.read()[0], [12, 71, 86])
        self.assertEqual(model[:8], b"SVSEMR01")
        self.assertEqual(hashlib.sha256(model[:-32]).digest(), model[-32:])
        self.assertTrue(stats["ranking_only"])
        self.assertEqual(model, other)
        self.assertEqual(stats["reference_parents"], 1)
        self.assertGreater(S.cut(np.ones(1000), 1000), 1)
