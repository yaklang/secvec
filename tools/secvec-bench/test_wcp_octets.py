import gzip
import json
import tempfile
import unittest
from pathlib import Path

from corpus import FRAME, file_sha, frames, sha
from wcp_octets import project


class WCPOctets(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.tmp = Path(work.name)
        self.archive = self.tmp / "rows.jsonl"
        self.raw = self.tmp / "original.bin"
        self.out = self.tmp / "diagnostic"
        self.body = b"\x0a\x04\x00\xff\x80A"
        self.row = dict(method="POST", url="/logs", data=self.body.decode("latin-1"),
                        headers={"Content-Type": "application/x-protobuf", "Content-Length": "6"})

    def frame(self, data, *, idx=7, y=0, extra=b""):
        # Independent historical fixture, including the rewritten length.
        raw = (b"POST /logs HTTP/1.1\r\nContent-Type: application/x-protobuf\r\n" + extra +
               b"Host: bench.example.test\r\nAccept: */*\r\nUser-Agent: Mozilla/5.0\r\n" +
               b"Content-Length: %d\r\n\r\n" % len(data) + data)
        return FRAME.pack(idx, y, len(raw)) + raw

    def run_case(self, rows, raw, projection="protobuf"):
        self.archive.write_text("".join(json.dumps(x) + "\n" for x in rows))
        self.raw.write_bytes(raw)
        return project(self.raw, self.archive, self.out, projection)

    def test_identity_and_both_labels(self):
        wire = self.row["data"].encode()
        other = self.frame(wire, idx=11).replace(b"/logs", b"/news")
        original = self.frame(wire) + other + self.frame(wire, idx=3, y=1)
        expected = self.frame(self.body) + other + self.frame(self.body, idx=3, y=1)
        r = self.run_case([self.row], original)
        self.assertEqual(self.raw.read_bytes(), original)
        self.assertEqual((self.out / "requests.bin").read_bytes(), expected)
        self.assertEqual(r["counts"], {"projected": 2, "unmatched": 1})
        self.assertEqual(r["original_sha256"], sha(original))
        self.assertEqual(r["derived_sha256"], sha(expected))
        self.assertEqual(r["archive_sha256"], file_sha(self.archive))
        log = [json.loads(x) for x in (self.out / "changes.jsonl").read_text().splitlines()]
        self.assertEqual([x["ordinal"] for x in log], [0, 2])
        self.assertEqual(log[0]["derived"], sha(next(frames(self.out / "requests.bin"))[-1]))
        self.assertEqual(log[0]["parent"], sha(next(frames(self.raw))[-1]))
        self.assertEqual((self.out.stat().st_mode & 0o077), 0)
        with self.assertRaises(FileExistsError):
            project(self.raw, self.archive, self.out, "protobuf")

    def test_uncertain_bytes_are_preserved(self):
        alt = dict(self.row, headers={**self.row["headers"], "Content-Length": "8"})
        encoded = dict(self.row, headers={**self.row["headers"], "Content-Encoding": "gzip"})
        lost = dict(self.row, data="ab\ufffd")
        plain = dict(self.row, data="text")
        wire = self.row["data"].encode()
        src = (self.frame(wire) + self.frame(wire, extra=b"Content-Encoding: gzip\r\n") +
               self.frame(lost["data"].encode()) + self.frame(b"text"))
        r = self.run_case([self.row, alt, encoded, lost, plain], src)
        self.assertEqual(r["counts"], {"ambiguous": 1, "encoded": 1, "not_reversible": 1, "identical": 1})
        self.assertEqual(r["derived_sha256"], r["original_sha256"])
        self.assertEqual((self.out / "changes.jsonl").read_bytes(), b"")

    def test_length_requires_original_header(self):
        row = dict(self.row, headers={"Content-Type": "application/x-protobuf"})
        r = self.run_case([row], self.frame(self.row["data"].encode()))
        self.assertEqual(r["counts"], {"length_unconfirmed": 1})

    def test_gzip_requires_one_complete_bounded_member(self):
        data = gzip.compress(b'{"unit":"pages"}', mtime=0)
        large = gzip.compress(b" " * ((4 << 20) + 1), mtime=0)
        bad_crc = bytearray(data)
        bad_crc[-8] ^= 1
        src, dst, rows = bytearray(), bytearray(), []
        for i, b in enumerate((data, bytes(bad_crc), data[:-1], data + data, data + b"x", large)):
            headers = {**self.row["headers"], "Content-Encoding": "gzip", "Content-Length": str(len(b))}
            text = b.decode("latin-1")
            rows.append(dict(self.row, data=text, headers=headers))
            kw = dict(idx=i, extra=b"Content-Encoding: gzip\r\n")
            src.extend(self.frame(text.encode(), **kw))
            dst.extend(self.frame(b if i == 0 else text.encode(), **kw))
        r = self.run_case(rows, src, "gzip")
        self.assertEqual(r["counts"], {"projected": 1, "unverified_gzip": 5})
        self.assertEqual((self.out / "requests.bin").read_bytes(), dst)

    def test_no_partial_publication(self):
        wire = self.frame(self.row["data"].encode())
        for data in [wire + b"x", wire[:-1], wire.replace(b"/logs", b"/news")]:
            with self.assertRaises(ValueError):
                self.run_case([self.row], data)
            self.assertFalse(self.out.exists())
        self.archive.write_text('{"headers":{},"headers":{}}\n')
        with self.assertRaises(ValueError):
            project(self.raw, self.archive, self.out, "protobuf")
        self.assertFalse(self.out.exists())
