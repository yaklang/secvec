"""End-to-end synthetic carriers with independent out-of-fold teachers."""

import io
import json
import struct
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from test_train_field_rank import HAS_ML, digest

if HAS_ML:
    import numpy as np

    import train_http_semantic_rank as H


def lines(rows):
    return b"".join(json.dumps(r).encode() + b"\n" for r in rows)


@unittest.skipUnless(HAS_ML, "requires the offline training environment")
class HTTPTraining(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name, "plan.json")
        self.teacher = self.path.with_suffix(".svsr")
        self.teacher.write_bytes(H.encoder.seal(struct.pack("<8sI", b"SVSEMR01", 3)))

    def put(self, spec, key, file, data):
        path = self.path.parent / file
        path.write_bytes(data)
        spec[key] = file
        spec[key + "_sha256"] = H.digest(data).hex()

    def sample(
        self,
        *,
        change=None,
        teacher=None,
        parent=None,
        slot=None,
        partial=0,
        n=2,
        feature=392,
    ):
        spec = {
            "folds": [],
            "teacher_sha256": H.digest(self.teacher.read_bytes()).hex(),
        }
        owners = []
        for j in range(2):
            item = {
                "fold": j,
                "teacher_folds": [1 - j],
                "teacher_sha256": digest(j + 2000),
            }
            rows = []
            blob = bytearray(
                H.HEADER.pack(
                    b"SVHS0001", H.WIDTH, bytes.fromhex(item["teacher_sha256"])
                )
            )
            if j == 0 and teacher:
                item.update(teacher)
            for i in range(n):
                p = i + j * n
                owner = {
                    "sample_id": str(p),
                    "parent": digest(p),
                    "sha256": digest(p),
                    "fold": j,
                    "group": str(p),
                    "source_group": "test",
                    "family": "example",
                    "template_group": str(p),
                    "label": "attack" if i % 2 else "benign",
                    "partition": "training",
                    "supervision": "reviewed",
                    "training_eligible": True,
                }
                manifest = {
                    "id": i,
                    "sha256": digest(200 + p),
                    "fold": j,
                    "parent": digest(p),
                    "partition": "training",
                    "verified_equal": True,
                    "context_parents": [digest(p - 1)] if i % 2 else [],
                    "start": 14,
                    "end": 18,
                    "location": 5,
                    "wire_sha256": digest(400 + p),
                }
                if p == 1:
                    owner.update(parent or {})
                    manifest.update(change or {})
                rows.append(manifest)
                owners.append(owner)
                blob.extend(
                    H.REQUEST.pack(
                        i, 32, 4, 3, 2, 1, 0, 0, partial, bytes.fromhex(digest(200 + p))
                    )
                )
                slots = np.zeros(2, H.VALUE)
                slots["index"] = [3, 1]
                slots["rank"] = [1, 3]
                slots["start"] = [6, 14]
                slots["end"] = [10, 18]
                slots["location"] = 5
                slots["wire"] = [
                    bytes.fromhex(digest(800 + p)),
                    bytes.fromhex(digest(400 + p)),
                ]
                slots["x"][:, [140, 146, 359]] = 1
                slots["x"][:, 358] = 2
                slots["x"][1, feature] = i % 2
                if p == 1 and slot:
                    slot(slots)
                blob.extend(slots.tobytes())
            self.put(item, "observations", f"{j}.bin", blob)
            self.put(item, "manifest", f"{j}.jsonl", lines(rows))
            spec["folds"].append(item)
        self.put(spec, "parents", "parents.jsonl", lines(owners))
        self.path.write_text(json.dumps(spec), encoding="utf-8")
        return spec

    def test_binding(self):
        self.sample()
        (x, target, n, owners, y), _ = H.read_inputs(self.path)
        self.assertEqual(x.shape, (8, H.WIDTH))
        self.assertEqual(n.tolist(), [2] * 4)
        self.assertEqual(target.tolist(), [False, True] * 4)
        self.assertEqual(
            owners.tobytes(), b"".join(bytes.fromhex(digest(i)) for i in range(4))
        )
        self.assertEqual(y.tolist(), [False, True] * 2)
        for key, val in [
            ("fold", False),
            ("partition", "calibration"),
            ("id", True),
            ("sha256", digest(2010)),
            ("verified_equal", 1),
            ("parent", digest(3)),
            ("context_parents", [digest(2)]),
            ("context_parents", [digest(1)]),
            ("start", 15),
            ("end", 19),
            ("location", 2),
            ("wire_sha256", digest(400)),
            ("context_parents", [digest(0)] * 2),
        ]:
            self.sample(change={key: val})
            with self.subTest(key=key, val=val), self.assertRaises(ValueError):
                H.read_inputs(self.path)
        for opts in [
            {"teacher": {"teacher_folds": [0]}},
            {"teacher": {"teacher_folds": [True]}},
            {"teacher": {"teacher_sha256": digest(2001)}},
            {"parent": {"training_eligible": False}},
            {"parent": {"supervision": "candidate"}},
            {"parent": {"template_group": "2"}},
            {"partial": 1},
        ]:
            self.sample(**opts)
            with self.subTest(opts=opts), self.assertRaises(ValueError):
                H.read_inputs(self.path)

    def test_integrity(self):
        for col, key, val in [
            ("x", (1, 0), np.nan),
            ("rank", 1, 1),
            ("index", 1, 3),
            ("end", 0, 33),
            ("container", 0, 1),
            ("x", (1, 140), 0),
            ("x", (0, 358), 3),
            ("wire", 1, bytes.fromhex(digest(0))),
        ]:
            change = {"wire_sha256": digest(0)} if col == "wire" else None
            self.sample(
                slot=lambda a, col=col, key=key, val=val: a[col].__setitem__(key, val),
                change=change,
            )
            with self.subTest(col=col, key=key), self.assertRaises(ValueError):
                H.read_inputs(self.path)
        for file, key in [("0.bin", "observations"), ("0.jsonl", "manifest")]:
            for damage in (
                lambda b: b[:-32],
                lambda b: b + b,
                lambda b, key=key: (
                    b.replace(b"{", b'{"fold":0,', 1) if key == "manifest" else b[8:]
                ),
            ):
                spec = self.sample()
                path = self.path.parent / file
                data = damage(path.read_bytes())
                path.write_bytes(data)
                with self.assertRaisesRegex(ValueError, "changed"):
                    H.read_inputs(self.path)
                self.put(spec["folds"][0], key, file, data)
                self.path.write_text(json.dumps(spec), encoding="utf-8")
                with self.assertRaises(ValueError):
                    H.read_inputs(self.path)

    def test_loss(self):
        # Two distinct benign views of one parent, one positive with an
        # unrelated context field. Adding a view cannot increase total mass.
        f, label = H.loss(
            np.array([True, False, True, False, True]),
            np.array([2, 1, 2]),
            np.array([0, 0, 1]),
            np.array([False, False, True]),
        )
        self.assertEqual(label.tolist(), [False] * 4 + [True])
        g, _ = f(np.zeros(5), None)
        self.assertAlmostEqual(g[:2].sum(), g[2])
        self.assertAlmostEqual(g[:3].sum(), 0.8)
        self.assertAlmostEqual(g[4], -0.2)
        z = np.array([0.3, -0.7, 1.2, 3.0, -2.0])
        g, h = f(z, None)
        self.assertEqual((g[3], h[3]), (0, 0))

        def objective(z):
            pooled = (np.logaddexp(z[0] * 1.6, z[1] * 1.6) - np.log(2)) / 1.6
            return 0.8 * (
                0.4 * np.logaddexp(0, z[0])
                + 0.6 * np.logaddexp(0, pooled)
                + np.logaddexp(0, z[2])
            ) + 0.4 * np.logaddexp(0, -z[4])

        for i, d in enumerate(np.eye(len(z)) * 1e-5):
            self.assertAlmostEqual(g[i], (objective(z + d) - objective(z - d)) / 2e-5)
            self.assertAlmostEqual(
                h[i], (f(z + d, None)[0][i] - f(z - d, None)[0][i]) / 2e-5
            )

    def test_attribution_loss(self):
        args = (
            np.array([False, True, True, False, True]),
            np.array([2, 2, 1]),
            np.array([0, 1, 2]),
            np.array([True, False, True]),
        )
        f, labels = H.loss(*args, ranking_weight=0.22, benign_pooling=0.9)
        self.assertEqual(labels.tolist(), [False, True, False, False, True])
        z = np.array([1.3, -0.5, 0.2, 0.4, 1.7])
        g, h = f(z, None)

        def objective(z):
            margin = np.logaddexp(0, (z[0] - z[1]) * 1.6) / 1.6
            pooled = (np.logaddexp(z[2] * 1.6, z[3] * 1.6) - np.log(2)) / 1.6
            return 0.3 * (
                np.logaddexp(0, -z[1]) + 0.22 * margin + np.logaddexp(0, -z[4])
            ) + 2.4 * (0.1 * np.logaddexp(0, z[2]) + 0.9 * np.logaddexp(0, pooled))

        for i, d in enumerate(np.eye(len(z)) * 1e-5):
            self.assertAlmostEqual(g[i], (objective(z + d) - objective(z - d)) / 2e-5)
            self.assertAlmostEqual(
                h[i], (f(z + d, None)[0][i] - f(z - d, None)[0][i]) / 2e-5
            )
        for value in (-0.1, 1.1, np.nan, np.inf):
            with self.assertRaisesRegex(ValueError, "weight"):
                H.loss(*args, ranking_weight=value)
            with self.assertRaisesRegex(ValueError, "weight"):
                H.loss(*args, benign_pooling=value)

    def test_feature_remapping(self):
        # The only separating column in each input is the last column
        # of the reduced fit. Decode the root split in the full schema.
        for view, feature in [
            ("local", 190),
            ("wire", 87),
            ("context", 357),
            ("context-sequence", 357),
        ]:
            self.sample(n=64, feature=feature)
            output = self.path.with_suffix("." + view)
            args = list(map(str, (self.path, self.teacher, output)))
            args.extend(
                ["--view", view, "--ranking-weight", "0.22", "--benign-pooling", "0.9"]
            )
            report = io.StringIO()
            with redirect_stdout(report):
                H.main(args)
            summary = json.loads(report.getvalue())
            self.assertEqual(summary["view"], view)
            self.assertEqual(summary["ranking_weight"], 0.22)
            self.assertEqual(summary["benign_pooling"], 0.9)
            blob = output.read_bytes()
            first_node = 48 + struct.calcsize("<8sHHdddd") + 1
            self.assertEqual(struct.unpack_from("<H", blob, first_node)[0], feature)

    def test_training(self):
        self.sample(n=40)
        output = self.path.with_suffix(".svhs")
        args = list(map(str, (self.path, self.teacher, output)))
        report = io.StringIO()
        with redirect_stdout(report):
            H.main(args)
        blob = output.read_bytes()
        self.assertEqual(blob[:12], struct.pack("<8sI", b"SVHSRM01", 1))
        self.assertEqual(blob[12:44], H.digest(self.teacher.read_bytes()))
        self.assertEqual(blob[48:56], b"SVHSRF01")
        self.assertEqual(H.digest(blob[:-32]), blob[-32:])
        self.assertEqual(json.loads(report.getvalue())["sha256"], H.digest(blob).hex())
        for seeds in (["1", "2", "1"], ["-1"], [str(1 << 31)]):
            with self.assertRaisesRegex(ValueError, "seeds"):
                H.main([*args, "--seeds", *seeds])
        self.teacher.write_bytes(b"other")
        with self.assertRaisesRegex(ValueError, "wrong final teacher"):
            H.main(args)
