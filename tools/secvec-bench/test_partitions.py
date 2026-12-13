"""The development marker of a benchmark view must not grant access."""

import dataclasses
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import corpus
import partitions as pt


class RegistryTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        root = self.root = self.work / "plain"
        root.mkdir()
        self.source = corpus.Source(
            "fixture",
            "https://unit.invalid",
            "v1",
            "CC0-1.0",
            corpus.sha(b"input"),
            "generated",
            "unit",
            "app",
        )
        catalog = dataclasses.asdict(self.source)
        catalog["redistributable"] = True
        corpus.emit(root / "SOURCES.json", {"sources": {"fixture": catalog}})
        training = [
            (b"fit\x00\xff", "benign"),
            (b"calibrate", "attack"),
            (b"conflict", "ambiguous"),
            (b"policy", "protocol_anomaly"),
        ]
        allrows = []
        sizes = {}
        for part, split in pt.PARTITIONS.items():
            rows = training if part == "training" else [(part.encode(), "benign")]
            sizes[part] = len(rows)
            allrows.extend(rows)
            self.write(part, part, split, rows)
        self.write("benchmarks/B05", "development", "development", allrows[::-1])
        corpus.emit(
            root / "MANIFEST.json",
            {
                "schema": "secvec.next.package.v1",
                "partitions": sizes,
                "packaged_plaintext_records": len(allrows),
                "benchmarks": {"B05": len(allrows)},
            },
        )
        self.idx = self.work / "registry"
        self.st = pt.build(root, self.idx)
        self.r = self.enterContext(pt.Registry(root, self.idx))

    def write(self, name, part, split, records):
        base = self.root / name / "payload"
        base.parent.mkdir(parents=True)
        with corpus.Writer(
            base, "payload", [self.source], version="test", split=split
        ) as w:
            for raw, label in records:
                w.add(
                    raw,
                    source="fixture",
                    original=label,
                    label=label,
                    confidence="high",
                    application="app",
                    template=corpus.sha(raw),
                    parent=corpus.sha(raw),
                    basis="offline fixture",
                )
        lines = Path(f"{base}.jsonl")
        data = bytearray()
        for doc in map(json.loads, lines.read_bytes().splitlines()):
            doc.update(
                extension_schema="secvec.corpus.ext.v1",
                license="CC0-1.0",
                partition=part,
                raw_length=doc["raw_bytes"]["length"],
                attack_family="unspecified",
            )
            data += corpus.dump(doc) + b"\n"
        lines.write_bytes(data)
        meta = Path(f"{base}.manifest.json")
        m = corpus.load(meta)
        m.update(extension_schema="secvec.corpus.ext.v1", partition=part)
        m["files"]["jsonl"].update(sha256=corpus.sha(data), bytes=len(data))
        corpus.emit(meta, m)

    def plan(self, **kw):
        file = self.work / "plan"
        corpus.emit(file, dict(index_sha256=self.st["index_sha256"], **kw))
        return {"plan": file, "plan_sha256": corpus.file_sha(file)}

    def select(self, purpose, **kw):
        return list(self.r.rows("B05", "payload", purpose, **kw))

    def test_permissions_and_order(self):
        self.assertEqual(self.st["views"]["B05"]["disagreements"]["partition"], 7)
        self.assertEqual([b for _, _, b in self.select("develop")], [b"development"])
        self.assertEqual([b for _, _, b in self.select("diagnose")], [b"diagnostics"])
        ordered = self.select("training_profile", order=list(range(7, -1, -1)))
        self.assertEqual([v[1]["id"] for v in ordered], list(range(4)))
        self.assertEqual(ordered[0][2], b"fit\x00\xff")
        self.assertEqual(ordered[0][0], 7)
        self.assertEqual(ordered[3][1]["reviewed_label"], "protocol_anomaly")
        for purpose in [
            "fit",
            "calibrate",
            "cross_application",
            "validate",
            "sealed_final",
        ]:
            with self.assertRaises((ValueError, PermissionError)):
                self.select(purpose)
        for order in [[0], [0] * 8, [False, *range(1, 8)]]:
            with self.assertRaises(ValueError):
                self.select("develop", order=order)
        with self.assertRaises(PermissionError):
            list(self.r.rows("B11", "payload", "develop"))

    def test_training_scope(self):
        def roster(rows):
            return self.plan(
                schema="secvec.training.v1",
                task="B05",
                kind="payload",
                lineage_sha256=corpus.sha(b"lineage"),
                rows=rows,
            )

        fit = [0, corpus.sha(b"fit\x00\xff"), "benign", 12, "fit"]
        cal = [1, corpus.sha(b"calibrate"), "attack", 13, "calibrate"]
        valid = roster([fit, cal])
        self.assertEqual(self.select("fit", **valid)[0][1]["id"], 0)
        self.assertEqual(self.select("calibrate", **valid)[0][1]["id"], 1)
        for bad in [
            fit,
            cal[:3] + [12, "calibrate"],
            [1, *fit[1:]],
            [0, corpus.sha(b"development"), "benign", 1, "fit"],
            [2, corpus.sha(b"conflict"), "ambiguous", 15, "fit"],
            [3, corpus.sha(b"policy"), "benign", 16, "fit"],
        ]:
            with self.assertRaises(ValueError):
                self.select("fit", **roster([fit, bad]))
        with self.assertRaises(ValueError):
            self.select("fit", **valid)

    def test_acceptance_requires_intact_artifacts(self):
        model = self.work / "model"
        model.write_bytes(b"v1")
        plan = self.plan(
            schema="secvec.freeze.v1",
            purpose="validate",
            inputs=[["B05", "payload"]],
            artifacts={model.name: corpus.file_sha(model)},
            metrics=["recall"],
        )
        self.assertEqual(self.select("validate", **plan)[0][2], b"validation")
        for purpose in ("cross_application", "develop"):
            with self.assertRaises(ValueError):
                self.select(purpose, **plan)
        model.write_bytes(b"v2")
        with self.assertRaises(ValueError):
            self.select("validate", **plan)

    def test_changed_data_is_rejected(self):
        m = self.root / "development/payload.bin"
        m.write_bytes(m.read_bytes()[:-1] + b"0")
        with self.assertRaisesRegex(ValueError, "bytes changed"):
            self.select("develop")
        doc = self.root / "training/payload.jsonl"
        doc.write_bytes(doc.read_bytes().replace(b"benign", b"attack"))
        with self.assertRaisesRegex(ValueError, "metadata changed"):
            self.select("training_profile")

    def test_destinations(self):
        for dest in [self.idx, self.root / "meta"]:
            with self.assertRaises(ValueError):
                pt.build(self.root, dest)
