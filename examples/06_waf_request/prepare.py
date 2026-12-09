"""Prepare offline HTTP observations for the SecVec request feature encoder.

Inputs are local, checksummed Parquet files, the open-appsec legitimate archive
and an immutable WAMM SQLite file. Raw request fields exist only in the scratch directory.
"""

import argparse
import base64
import hashlib
import json
import re
import sqlite3
from collections import Counter
from pathlib import Path
from urllib.parse import unquote
from zipfile import ZipFile

import pyarrow as pa
import pyarrow.parquet as pq

METHOD = re.compile(rb"^[!#$%&'*+.^_`|~A-Za-z0-9-]{1,32}$")
CTYPE = re.compile(rb"(?im)^content-type:[ \t]*([^;\r\n]{1,160})")
MEDIA = re.compile(r"^[a-z0-9!#$&^_.+-]+/[a-z0-9!#$&^_.+-]+$")
WORD = re.compile(r"^[a-z_-]+(?:\.[a-z]{1,8})?$")
UUID = re.compile(r"^[a-f0-9-]{12,}$")
NUMBERS = re.compile(r"\d+")
WAMM_FAMILIES = {
    "000": None,
    "66": "sqli",
    "88": "command_injection",
    "126": "path_traversal",
    "79": "xss",
    "918": "ssrf",
    "248": "command_injection",
    "1336": "ssti",
    "94": "code_injection",
}
STAGE_SCHEMA = pa.schema(
    [
        ("request_id", pa.binary(32)),
        ("route_group", pa.binary(16)),
        ("bucket", pa.uint8()),
        ("source", pa.string()),
        ("upstream_split", pa.string()),
        ("origin", pa.string()),
        ("label", pa.uint8()),
        ("family", pa.string()),
        ("method", pa.string()),
        ("target", pa.string()),
        ("content_type", pa.string()),
        ("body", pa.binary()),
        ("header_count", pa.uint16()),
        ("query_count", pa.uint16()),
        ("target_bytes", pa.uint32()),
        ("body_bytes", pa.uint32()),
    ]
)


def route_key(target):
    path = unquote(target.partition("?")[0]).casefold()
    parts = []
    for value in path.split("/"):
        if not value:
            continue
        if len(value) > 36 or UUID.fullmatch(value) or value.isdecimal():
            value = ":id"
        else:
            value = NUMBERS.sub("0", value)
            if not WORD.fullmatch(value.replace("0", "a")):
                value = ":value"
        parts.append(value)
        if len(parts) == 4:
            break
    return hashlib.sha256(("/" + "/".join(parts)).encode()).digest()


def raw_parts(raw):
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        head, sep, body = raw.partition(b"\n\n")
    first, _, headers = head.partition(b"\n")
    method, space, rest = first.rstrip(b"\r").partition(b" ")
    target, space2, version = rest.rpartition(b" ")
    if not space or not space2 or not version.upper().startswith(b"HTTP/"):
        return None
    try:
        return method, target.decode("utf8"), headers, body
    except UnicodeDecodeError:
        return None


def normalize(parts):
    if parts is None:
        return None
    method, target, headers, body = parts
    if not METHOD.fullmatch(method) or not target or "\n" in target or "\r" in target:
        return None
    # Absolute-form and origin-form have the same ingress representation.
    prefix = re.match(r"(?i)^https?://[^/?]*", target)
    if prefix:
        target = target[prefix.end() :]
        if not target.startswith("/"):
            target = "/" + target
    target_buf = target.encode("utf8")
    if len(target_buf) > 65536 or len(body) > 1024 * 1024:
        return None
    content = CTYPE.search(headers)
    media = content[1].strip().lower().decode("ascii", "ignore") if content else ""
    if not MEDIA.fullmatch(media):
        media = ""
    digest = hashlib.sha256()
    for field in (method, target_buf, media.encode(), body):
        digest.update(len(field).to_bytes(4, "big"))
        digest.update(field)
    group = route_key(target)
    query = target.partition("?")[2]
    return {
        "request_id": digest.digest(),
        "route_group": group[:16],
        "bucket": int.from_bytes(group[:4], "big") % 100,
        "method": method.decode("ascii"),
        "target": target,
        "content_type": media,
        "body": body,
        "header_count": min(sum(b":" in line for line in headers.splitlines()), 65535),
        "query_count": min(query.count("&") + 1, 65535) if query else 0,
        "target_bytes": len(target_buf),
        "body_bytes": len(body),
    }


def source_files(root, source):
    manifest = json.loads(Path(__file__).with_name("sources.json").read_text())
    entry = next(item for item in manifest if item["id"] == source)
    files = []
    for item in entry["files"]:
        if item["local"].endswith(".xz"):
            continue
        path = root / item["local"]
        if path.stat().st_size != item["bytes"]:
            raise ValueError(f"unexpected size for {path.name}")
        with path.open("rb") as f:
            if hashlib.file_digest(f, "sha256").hexdigest() != item["sha256"]:
                raise ValueError(f"unexpected SHA-256 for {path.name}")
        files.append(path)
    return sorted(files)


def records(root, source):
    files = source_files(root, source)
    if source == "waf_v2":
        for file in files:
            role = file.stem
            for batch in pq.ParquetFile(file).iter_batches(8192):
                for m, u, h, b, label in zip(
                    *(
                        batch.column(k).to_pylist()
                        for k in ("method", "url", "headers", "body", "label")
                    )
                ):
                    parts = (
                        (m or "").encode(),
                        u or "",
                        (h or "").encode(),
                        (b or "").encode(),
                    )
                    yield (
                        role,
                        "unspecified",
                        {"normal": 0, "anomalous": 1}.get(label),
                        None,
                        parts,
                    )
    elif source == "micro":
        for file in files:
            role = file.name.split("_")[1]
            for batch in pq.ParquetFile(file).iter_batches(8192):
                for raw, label, family, origin in zip(
                    *(
                        batch.column(k).to_pylist()
                        for k in ("raw_bytes_b64", "label", "family", "source")
                    )
                ):
                    # Only use the publisher's generated observations here.
                    # Other components include material reused by other datasets.
                    if origin not in (
                        "synthetic",
                        "synthetic_heavy_control",
                        "synthetic_heavy_polymorphic",
                    ):
                        yield role, origin, None, None, None
                        continue
                    try:
                        parts = raw_parts(base64.b64decode(raw, validate=True))
                    except (ValueError, TypeError):
                        parts = None
                    yield role, origin, label, family if label else None, parts
    elif source == "openappsec":
        import orjson

        with ZipFile(root / "appsec-benign.zip") as archive:
            for name in sorted(archive.namelist()):
                if not name.startswith("Legitimate/") or not name.lower().endswith(
                    ".json"
                ):
                    continue
                capture = hashlib.sha256(name.encode()).digest()
                role = "external" if capture[0] < 32 else "train"
                with archive.open(name) as f:
                    for record in orjson.loads(f.read()):
                        headers = record.get("headers") or {}
                        body = record.get("data") or ""
                        if (
                            not isinstance(headers, dict)
                            or not isinstance(body, str)
                            or len(body) > 1024 * 1024
                        ):
                            yield role, capture.hex()[:16], 0, None, None
                            continue
                        # Only the type and count of headers enter staging.
                        safe = []
                        for key, value in headers.items():
                            if key.casefold() == "content-type" and isinstance(
                                value, str
                            ):
                                safe.append(b"Content-Type: " + value.encode())
                            else:
                                safe.append(b"x:")
                        parts = (
                            (record.get("method") or "").encode(),
                            record.get("url") or "",
                            b"\n".join(safe),
                            body.encode(),
                        )
                        yield role, capture.hex()[:16], 0, None, parts
    elif source == "wamm":
        if not (root / "wamm.db").is_file():
            raise ValueError("missing WAMM database")
        con = sqlite3.connect(
            (root / "wamm.db").resolve().as_uri() + "?mode=ro&immutable=1", uri=True
        )
        try:
            # Treat the database as data. Do not execute any stored expressions.
            con.execute("pragma trusted_schema=off")
            for raw, tag in con.execute("select col1,col2 from combined_data"):
                code = tag.partition(" ")[0]
                if code not in WAMM_FAMILIES:
                    raise ValueError("unknown WAMM label")
                yield (
                    "external",
                    "wamm_v2",
                    int(code != "000"),
                    WAMM_FAMILIES[code],
                    raw_parts(raw.encode()),
                )
        finally:
            con.close()


def stage(root, dest, source):
    counters = Counter()
    buf = []
    dest.mkdir(parents=True, exist_ok=True)
    tmp = dest / (source + ".partial")
    with pq.ParquetWriter(
        tmp, STAGE_SCHEMA, compression="zstd", compression_level=2
    ) as out:
        for role, origin, label, family, parts in records(root, source):
            counters[role + "/read"] += 1
            if label not in (0, 1):
                counters[role + "/excluded_origin_or_label"] += 1
                continue
            row = normalize(parts)
            if row is None:
                counters[role + "/invalid_or_size_limit"] += 1
                continue
            row.update(
                source=source,
                upstream_split=role,
                origin=origin,
                label=label,
                family=family,
            )
            buf.append(row)
            counters[role + "/accepted"] += 1
            if len(buf) == 8192:
                out.write_table(pa.Table.from_pylist(buf, schema=STAGE_SCHEMA))
                buf.clear()
        if buf:
            out.write_table(pa.Table.from_pylist(buf, schema=STAGE_SCHEMA))
    tmp.replace(dest / (source + ".parquet"))
    (dest / (source + ".counts.json")).write_text(
        json.dumps(counters, sort_keys=True, indent=2) + "\n"
    )
    print(source, dict(counters), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument(
        "--source", choices=("waf_v2", "micro", "wamm", "openappsec"), required=True
    )
    args = parser.parse_args()
    stage(args.inputs, args.scratch, args.source)
