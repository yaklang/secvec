"""Build a separate B07 byte-projection diagnostic from a local WCP export.

Use the original WCP objects as UTF-8 JSONL. Preserve the header order
and archived Content-Length. Choose one projection for each experiment.
Neither engine decisions nor labels select bytes. Projected requests
are diagnostic views. The original network capture remains unknown.
"""

import argparse
import hashlib
import json
import os
import zlib
import tempfile
from collections import Counter
from pathlib import Path
from urllib.parse import quote

from corpus import FRAME, frames, sha


def unique(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise ValueError("duplicate archive key")
    return obj


def gzip_member(data):
    # Verify the checksum and trailer before accepting a single gzip member.
    # Limit decompression independently of the detector's own stage budgets.
    decoder = zlib.decompressobj(31)
    try:
        decoder.decompress(data, 4 << 20)
    except zlib.error:
        return False
    return decoder.eof and not decoder.unused_data


def entry(row, projection):
    """Reproduce the legacy UTF-8 frame exactly, including its header order."""
    headers = row["headers"]
    h = {k.lower(): v for k, v in headers.items()}
    if len(h) != len(headers):
        raise ValueError("ambiguous archive headers")
    if projection == "protobuf":
        if h.get("content-type", "").strip().lower() != "application/x-protobuf":
            return None
    elif projection == "gzip":
        if h.get("content-encoding", "").strip().lower() != "gzip":
            return None
    else:
        raise ValueError("unknown projection")
    method, target, text = row["method"], row["url"], row["data"]
    if not target.startswith("/") or not method.isascii() or not method.isalpha():
        raise ValueError("invalid archived request line")
    for value in (target, *headers, *headers.values()):
        if not isinstance(value, str) or "\r" in value or "\n" in value:
            raise ValueError("invalid archived header or target")
    if not target.isascii() or " " in target:
        target = quote(target, safe="/?&=#;:+$,%@![]'()*-._~")
    head = [f"{method} {target} HTTP/1.1"]
    for key, value in headers.items():
        if not key.startswith(":") and key.lower() not in ("content-length", "transfer-encoding"):
            head.append(f"{key}: {value}")
    defaults = (("Host", "bench.example.test"), ("Accept", "*/*"), ("User-Agent", "Mozilla/5.0"))
    for key, value in defaults:
        if key.lower() not in h:
            head.append(f"{key}: {value}")

    raw = text.encode("utf-8")
    head.append(f"Content-Length: {len(raw)}")
    digest = sha(("\r\n".join(head) + "\r\n\r\n").encode() + raw)
    if "transfer-encoding" in h or projection == "protobuf" and "content-encoding" in h:
        return digest, "encoded"
    if not text or len(text) == len(raw):
        return digest, "identical"
    try:
        data = text.encode("latin-1")
    except UnicodeEncodeError:
        return digest, "not_reversible"
    if h.get("content-length") != str(len(text)):
        return digest, "length_unconfirmed"
    if projection == "gzip" and not gzip_member(data):
        return digest, "unverified_gzip"
    return digest, "projected"


def index(archive, projection):
    """Keep only digests and eligibility. Fail closed on conflicting evidence."""
    table = {}
    digest = hashlib.sha256()
    with archive.open("rb") as src:
        for n, line in enumerate(src, 1):
            digest.update(line)
            try:
                item = entry(json.loads(line, object_pairs_hook=unique), projection)
            except (KeyError, TypeError, AttributeError, ValueError):
                raise ValueError(f"invalid WCP archive row {n}") from None
            if item is None:
                continue
            key, reason = item
            if table.setdefault(key, reason) != reason:
                table[key] = "ambiguous"
    if not table:
        raise ValueError("no applicable archive entries")
    return table, digest.hexdigest()


def octets(raw):
    head, body = raw.split(b"\r\n\r\n", 1)
    prefix, size = head.rsplit(b"\r\n", 1)
    if size != f"Content-Length: {len(body)}".encode():
        raise ValueError("archived frame length mismatch")
    data = body.decode("utf-8").encode("latin-1")
    return prefix + f"\r\nContent-Length: {len(data)}\r\n\r\n".encode() + data


def project(framed, archive, out, projection):
    """Keep the original IDs, order, label bytes and all unmatched frames."""
    if out.exists() or out.is_symlink():
        raise FileExistsError(out)
    table, source = index(archive, projection)
    before, after = hashlib.sha256(), hashlib.sha256()
    counts = Counter()
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        folder = Path(tmp)
        with (folder / "requests.bin").open("wb") as dst, (folder / "changes.jsonl").open("w") as log:
            for ordinal, (idx, y, _, raw) in enumerate(frames(framed)):
                header = FRAME.pack(idx, y, len(raw))
                before.update(header)
                before.update(raw)
                key = sha(raw)
                reason = table.get(key, "unmatched")
                counts[reason] += 1
                if reason == "projected":
                    raw = octets(raw)
                    header = FRAME.pack(idx, y, len(raw))
                    log.write(json.dumps(dict(ordinal=ordinal, id=idx, parent=key, derived=sha(raw))) + "\n")
                after.update(header)
                after.update(raw)
                dst.write(header)
                dst.write(raw)
        if counts.total() == counts["unmatched"]:
            raise ValueError("no exact frame matched the archive")
        report = dict(schema="secvec.wcp-octets.v1", scope="diagnostic_only", projection=projection,
                      rows=counts.total(),
                      counts=counts, archive_sha256=source, original_sha256=before.hexdigest(),
                      derived_sha256=after.hexdigest())
        (folder / "manifest.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        # Publish the three files together under a new, private directory.
        if out.exists() or out.is_symlink():
            raise FileExistsError(out)
        os.rename(folder, out)
    return report


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--projection", choices=("protobuf", "gzip"), required=True)
    p.add_argument("--framed", type=Path, required=True)
    p.add_argument("--archive", type=Path, required=True, help="original WCP objects, one per line")
    p.add_argument("--out", type=Path, required=True, help="new private diagnostic directory")
    args = p.parse_args()
    print(json.dumps(project(args.framed, args.archive, args.out, args.projection), sort_keys=True))
