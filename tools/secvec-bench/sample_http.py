"""Generate the public HTTP timing input for secvec-scale-bench.

Every frame contains one independently delimited synthetic HTTP/1.1 message.
The label byte is a placeholder. These inputs carry no security ground truth.
The output is local binary data. No addresses are resolved or contacted.
"""

import argparse
import hashlib
import json
from pathlib import Path

from corpus import FRAME


COUNT = 65536


def request(i):
    """Repeat a fixed mix of 32 operations with different IDs and field sizes."""
    group = i % 32
    item = str((i * 48271 + 17) % 1_000_003)
    header = "Host: shop.invalid\r\n"
    if group < 8:
        return f"GET /items/{item} HTTP/1.1\r\n{header}\r\n".encode()
    header += f"Cookie: locale=en; prefs=sort%3Dprice; page={i % 100}\r\n"
    if group < 18:
        path = f"/search?q=blue+notebook&aisle={item}&tag=paper&tag=office"
        return f"GET {path} HTTP/1.1\r\n{header}Accept: text/html, */*\r\n\r\n".encode()
    if group < 24:
        route, mime = "/cart", "application/x-www-form-urlencoded"
        body = f"item={item}&gift=on&note=Thank+you%21&qty={1 + i % 5}".encode()
    elif group < 31:
        route, mime = "/notes", "application/json"
        text = "Meeting notes / 笔记 " * (14 + i % 17 if group < 29 else 128)
        obj = {"id": item, "tags": ["team", "docs"], "doc": {"text": text}}
        body = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode()
    else:
        route, mime = "/files", "multipart/form-data; boundary=sv-sample"
        body = (f'--sv-sample\r\nContent-Disposition: form-data; name="doc"; filename="{item}.txt"\r\n'
                'Content-Type: text/plain\r\n\r\n' + "record,quantity\n" * 512 + "\r\n--sv-sample--\r\n").encode()
    head = (f"POST {route} HTTP/1.1\r\n{header}Content-Type: {mime}\r\n"
            f"Content-Length: {len(body)}\r\n\r\n")
    return head.encode() + body


def write(dest):
    digest = hashlib.sha256()
    with dest.open("xb") as f:
        for i in range(COUNT):
            raw = request(i)
            frame = FRAME.pack(i, 0, len(raw)) + raw
            digest.update(frame)
            f.write(frame)
    return digest.hexdigest()


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("dest", type=Path, help="new frame file")
    args = cli.parse_args()
    print(f"{write(args.dest)}  {args.dest}")
