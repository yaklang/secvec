import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import sample_http


class SampleHTTPTest(unittest.TestCase):
    def test_one_cycle(self):
        with tempfile.TemporaryDirectory() as d, patch.object(sample_http, "COUNT", 32):
            dest = Path(d) / "input.bin"
            digest = sample_http.write(dest)
            self.assertEqual(digest, "22e40647a2ea4fa94ac751fb90ee43c34473c696e3033a168b9d9e4f1de1a4e0")
            self.assertEqual(hashlib.sha256(dest.read_bytes()).hexdigest(), digest)
            with self.assertRaises(FileExistsError):
                sample_http.write(dest)
            frame = sample_http.FRAME
            with dest.open("rb") as f:
                for i in range(32):
                    ordinal, label, size = frame.unpack(f.read(frame.size))
                    self.assertEqual((ordinal, label), (i, 0))
                    raw = f.read(size)
                    self.assertEqual(raw, sample_http.request(i))
                    head, body = raw.split(b"\r\n\r\n", 1)
                    self.assertIn(b"Host: shop.invalid\r\n", head + b"\r\n")
                    if i < 18:
                        self.assertTrue(head.startswith(b"GET "))
                        self.assertFalse(body)
                    else:
                        self.assertTrue(head.startswith(b"POST "))
                        self.assertEqual(int(head.split(b"Content-Length: ")[1]), len(body))
                self.assertFalse(f.read())


if __name__ == "__main__":
    unittest.main()
