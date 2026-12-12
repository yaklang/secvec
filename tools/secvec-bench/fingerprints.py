"""Build private, byte-preserving overlap indexes from labeled >IBI files.

Exact hashes identify byte duplicates. A matching method, origin target and body
is a *candidate* for source overlap, as distinct clients can produce that tuple.
Coarse templates are for grouping and never change the source label.
"""

import argparse
import collections
import hashlib
import json
import re
import struct
from pathlib import Path

from corpus import emit, file_sha, frames

INDEX_VERSION = "secvec.overlap.v1"
VOLATILE = re.compile(
    rb"(?i)[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|[0-9a-f]{12,}|[0-9]+|[A-Za-z0-9_-]{24,}"
)
ABSOLUTE = re.compile(rb"(?i)^https?://[^/?#]+(?=[/?#]|$)")
CONTENT_TYPE = re.compile(rb"(?im)^content-type:[ \t]*([^\r\n;]+)")
HOST = re.compile(rb"(?im)^host:[ \t]*([^\r\n]*)")
DECIMAL = re.compile(rb"%[A-Fa-f0-9]{2}")
HEADER = re.compile(rb"(?m)^([a-zA-Z0-9_-]{1,80}):")
JSON_KEY = re.compile(rb'"([^"\\]{1,64})"\s*:')


def combine(*parts):
    h = hashlib.sha256()
    for part in parts:
        h.update(struct.pack(">Q", len(part)))
        h.update(part)
    return h.digest()


def template_parts(path, query, content_type, body):
    route = VOLATILE.sub(b"#", path[:2048].lower())
    query_names = b"&".join(VOLATILE.sub(b"#", p.partition(b"=")[0][:96]) for p in query[:4096].split(b"&"))
    form_names = b""
    if content_type == b"application/x-www-form-urlencoded":
        form_names = b"&".join(VOLATILE.sub(b"#", p.partition(b"=")[0][:96]) for p in body[:4096].split(b"&"))
    elif b"json" in content_type:
        form_names = b",".join(JSON_KEY.findall(body[:4096]))
    return route, query_names, content_type, form_names


def http_parts(raw):
    head, _, body = raw.partition(b"\r\n\r\n")
    start, _, headers = head.partition(b"\r\n")
    method, _, suffix = start.partition(b" ")
    target = suffix.rpartition(b" ")[0]
    target = ABSOLUTE.sub(b"", target, 1)
    if not target or target[:1] == b"?":
        target = b"/" + target
    path, _, query = target.partition(b"?")
    content = CONTENT_TYPE.search(headers)
    host = HOST.search(headers)
    return (
        method,
        path,
        query,
        target,
        body,
        headers,
        content[1].strip().lower() if content else b"",
        host[1].strip().lower() if host else b"",
    )


def features(raw):
    method, path, query, target, body, headers, content, host = http_parts(raw)
    form = content == b"application/x-www-form-urlencoded"
    nparams = (query.count(b"&") + 1 if query else 0) + (body.count(b"&") + 1 if form and body else 0)
    apparent = b"%" in target or b"%" in body
    # Indicators only. Counted key/value pairs are not a parser's field count.
    return {
        "sha256": hashlib.sha256(raw).digest(),
        "tuple_sha": combine(method, target, body),
        "template": combine(method, *template_parts(path, query, content, body))[:16],
        "application_hint": combine(host)[:16] if host else b"\0" * 16,
        "bytes": len(raw),
        "entity_bytes": len(body),
        "url_bytes": len(target),
        "header_count": headers.count(b"\r\n") + 1 if headers else 0,
        "query_form_pairs": min(65535, nparams),
        "pct_depth_hint": 0
        if not apparent
        else 2
        if b"%25" in target or b"%25" in body
        else 1
        if DECIMAL.search(target) or DECIMAL.search(body)
        else 0,
        "kind": "multipart"
        if b"multipart" in content
        else "rpc"
        if b"grpc" in content or b"proto" in content
        else "form"
        if form
        else "json"
        if b"json" in content
        else "xml"
        if b"xml" in content
        else "other_body"
        if body
        else "query"
        if query
        else "route",
        "distinctive": bool(len(query) + len(body) >= 16 or len(path) >= 24),
    }


def index(src, out):
    import pyarrow as pa
    import pyarrow.parquet as pq

    schema = pa.schema(
        [
            ("ordinal", pa.uint32()),
            ("id", pa.uint32()),
            ("y", pa.uint8()),
            ("offset", pa.uint64()),
            ("sha256", pa.binary(32)),
            ("tuple_sha", pa.binary(32)),
            ("template", pa.binary(16)),
            ("application_hint", pa.binary(16)),
            ("bytes", pa.uint32()),
            ("entity_bytes", pa.uint32()),
            ("url_bytes", pa.uint32()),
            ("header_count", pa.uint32()),
            ("query_form_pairs", pa.uint16()),
            ("pct_depth_hint", pa.uint8()),
            ("kind", pa.string()),
            ("distinctive", pa.bool_()),
        ]
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists() or Path(str(out) + ".json").exists():
        raise FileExistsError(out)
    counts = collections.Counter()
    with pq.ParquetWriter(out, schema, compression="zstd", use_dictionary=["kind"]) as writer:
        batch = []
        for n, (idx, y, off, raw) in enumerate(frames(src)):
            f = features(raw)
            counts[y] += 1
            batch.append(dict(ordinal=n, id=idx, y=y, offset=off, **f))
            if len(batch) >= 8192:
                writer.write_table(pa.Table.from_pylist(batch, schema))
                batch = []
        if batch:
            writer.write_table(pa.Table.from_pylist(batch, schema))
    summary = {
        "schema": INDEX_VERSION,
        "sha256": file_sha(src),
        "index_sha256": file_sha(out),
        "counts": dict(counts),
        "rows": counts.total(),
    }
    emit(str(out) + ".json", summary)
    return summary


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("frames", type=Path)
    ap.add_argument("output", type=Path)
    args = ap.parse_args()
    print(json.dumps(index(args.frames, args.output), sort_keys=True))
