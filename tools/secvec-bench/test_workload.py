"""Small byte-level controls. No public or user requests are needed."""

import io
import tempfile
import unittest
from pathlib import Path

from corpus import FRAME, Source, Writer, file_sha, frames, load
from score import read_jsonl
from workload import SCHEMA, build, unique

A = b"POST /demo?q=%25C3 HTTP/1.1\r\nHost: a.example\r\nX-Key: 1\r\nX-Key: 2\r\nContent-Length: 2\r\n\r\n\0\xff"
B = b"GET /search?text=two%20words HTTP/1.1\r\nHost: b.example\r\n\r\n"


class WorkloadTest(unittest.TestCase):
    def setUp(self):
        files = tempfile.TemporaryDirectory()
        self.addCleanup(files.cleanup)
        self.home = Path(files.name)
        self.paths = {"x": self.home / "x.bin", "z": self.home / "z.bin"}
        for k, raw in {"x": A, "z": B}.items():
            with self.paths[k].open("wb") as stream:
                for i in range(11):
                    stream.write(FRAME.pack(60 + i, i % 2, len(raw)))
                    stream.write(raw)
        self.recipe = {
            "schema": SCHEMA,
            "id": "mix-v1",
            "seed": "local",
            "order": "hash",
            "inputs": [
                {
                    "id": k,
                    "sha256": file_sha(p),
                    "origin": "synthetic",
                    "version": "2026-12",
                    "transport": "wire",
                    "take": n,
                }
                for (k, p), n in zip(self.paths.items(), [4, "all"], strict=True)
            ],
        }

    def test_determinism_and_recovery(self):
        one, two = self.home / "one", self.home / "two"
        a = build(self.recipe, self.paths, one)
        b = build(self.recipe, dict(reversed(list(self.paths.items()))), two)
        self.assertEqual(a, b)
        self.assertEqual(a, load(one / "workload.json"))
        self.assertEqual(a["rows"], 15)
        self.assertEqual(a["request_bytes"], 4 * len(A) + 11 * len(B))
        self.assertEqual(a["max_request_bytes"], len(A))
        self.assertEqual(a["input_sha256"], file_sha(two / "requests.bin"))
        self.assertEqual(a["mapping_sha256"], file_sha(two / "mapping.jsonl"))
        self.assertEqual({"1": 11, "2": 4}, a["distribution"]["pct_depth_hint"])
        original = {k: list(frames(p)) for k, p in self.paths.items()}
        chosen = set()
        for n, (m, (idx, y, _, raw)) in enumerate(
            zip(read_jsonl(one / "mapping.jsonl"), frames(one / "requests.bin"), strict=True)
        ):
            self.assertEqual((idx, m["id"], m["y"]), (n, n, y))
            self.assertEqual((m["original_id"], y, m["raw_offset"], raw), original[m["source"]][m["ordinal"]])
            chosen.add((m["source"], m["ordinal"]))
        self.assertEqual(15, len(chosen))
        self.assertEqual({p.name for p in one.iterdir()}, {"mapping.jsonl", "requests.bin", "workload.json"})
        with self.assertRaises(FileExistsError):
            build(self.recipe, self.paths, one)
        self.recipe["seed"] = "second"
        self.assertNotEqual(
            a["mapping_sha256"], build(self.recipe, self.paths, self.home / "three")["mapping_sha256"]
        )

    def test_metadata_and_pipe_keep_original_bytes_private(self):
        out = self.home / "metadata"
        control = build(self.recipe, self.paths, out, "metadata")
        self.assertFalse((out / "requests.bin").exists())
        buf = io.BytesIO()
        self.assertRaises(ValueError, build, self.recipe, self.paths, self.home / "empty", "stdout")
        obs = build(self.recipe, self.paths, self.home / "pipe", "stdout", buf)
        self.assertFalse((self.home / "pipe" / "requests.bin").exists())
        for k in ("input_sha256", "mapping_sha256", "request_bytes", "sources"):
            self.assertEqual(control[k], obs[k])
        packet = self.home / "received.bin"
        packet.write_bytes(buf.getvalue())
        self.assertEqual(obs["input_sha256"], file_sha(packet))
        self.assertEqual(obs["request_bytes"], sum(len(r[-1]) for r in frames(packet)))

    def test_source_order(self):
        self.recipe["order"] = "source"
        out = self.home / "ordered"
        build(self.recipe, self.paths, out)
        order = [(x["source"], x["ordinal"]) for x in read_jsonl(out / "mapping.jsonl")]
        self.assertEqual(order, sorted(order))

    def test_invalid_inputs_are_not_published(self):
        first, second = self.recipe["inputs"]
        for field, value in (
            ("take", True),
            ("take", -1),
            ("take", 0),
            ("take", 12),
            ("transport", "trusted_decoded"),
            ("origin", "external"),
            ("sha256", "0" * 64),
            ("sha256", second["sha256"]),
            ("id", "z"),
        ):
            with self.subTest(field=field, value=value):
                bad = {**self.recipe, "inputs": [{**first, field: value}, second]}
                with self.assertRaises(ValueError):
                    build(bad, self.paths, self.home / "bad")
                self.assertFalse((self.home / "bad").exists())
        with self.assertRaises(ValueError):
            unique([("x", 1), ("x", 1)])
        with self.assertRaises(ValueError):
            build(self.recipe, {"x": self.paths["x"]}, self.home / "missing")
        self.paths["x"].write_bytes(b"\0")
        with self.assertRaises(ValueError):
            build(self.recipe, self.paths, self.home / "truncated")
        self.assertFalse((self.home / "truncated").exists())

    def test_split_and_transport(self):
        src = Source(
            "fixture", "https://example.invalid", "1", "test", "a" * 64, "unit test", "origin", "app"
        )
        for split, coverage, transport in [
            ("train", "complete", "wire"),
            ("development", "trusted_decoded", "wire"),
            ("development", "complete", "trusted_decoded"),
        ]:
            base = self.home / (split + coverage)
            with Writer(base, "http", [src], version="v1", split=split) as w:
                w.add(
                    A,
                    source="fixture",
                    original="authored",
                    label="benign",
                    confidence="medium",
                    application="app",
                    template="example",
                    parent="input",
                    basis="unit control",
                    coverage=coverage,
                )
            path = base.with_suffix(".bin")
            recipe = {
                **self.recipe,
                "inputs": [
                    {
                        "id": "t",
                        "origin": "synthetic",
                        "version": "1",
                        "sha256": file_sha(path),
                        "take": "all",
                        "transport": transport,
                    }
                ],
            }
            with self.assertRaises(ValueError):
                build(recipe, {"t": path}, self.home / "wrong")
        recipe["inputs"][0]["transport"] = "wire"
        self.assertEqual(1, build(recipe, {"t": path}, self.home / "ok")["rows"])


if __name__ == "__main__":
    unittest.main()
