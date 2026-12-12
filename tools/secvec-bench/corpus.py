"""Versioned binary corpora for offline secvec-replay. Python 3.11+."""

import collections
import dataclasses
import hashlib
import json
import os
import struct
import tempfile
from pathlib import Path

SCHEMA = "secvec.corpus.v1"
FRAME = struct.Struct(">IBI")
LABELS = frozenset(("benign", "attack", "protocol_anomaly", "business_anomaly", "ambiguous", "unknown"))
SPLITS = frozenset(("train", "calibration", "validation", "development", "blind"))
COVERAGE = frozenset(
    ("complete", "partial", "input_missing", "decode_limit", "trusted_decoded", "unsupported", "unspecified")
)
CONFIDENCE = frozenset(("high", "medium", "low", "unreviewed"))
INPUTS = frozenset(("payload", "http"))


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def file_sha(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def read_exclusions(path, sources):
    """Load only the requested sources from a shared training split audit."""
    rules = {}
    if path is None:
        return rules
    with Path(path).open("rb") as f:
        for line in f:
            r = json.loads(line)
            if (
                not isinstance(r, dict)
                or not all(
                    isinstance(r.get(k), str) and r[k].strip()
                    for k in ("dataset", "source", "reason", "sha256")
                )
                or type(r.get("id")) is not int
                or not 0 <= r["id"] < 1 << 32
                or type(r.get("y")) is not int
                or r["y"] not in (0, 1)
                or len(r["sha256"]) != 64
                or any(c not in "0123456789abcdef" for c in r["sha256"])
            ):
                raise ValueError("invalid training exclusion")
            if r.get("split", "train") != "train" or r.get("partition", "train") != "train":
                raise ValueError("only training exclusions are allowed")
            if r["dataset"] not in sources:
                continue
            key = (r["dataset"], r["id"])
            if key in rules:
                raise ValueError("duplicate exclusion")
            rules[key] = (r["source"], r["sha256"], r["y"])
    return rules


def excluded(rules, dataset, row, source):
    """Consume exactly one record and check its provenance before omission."""
    key = (dataset, row["id"])
    if not rules or key not in rules:
        return False
    if rules[key] != (row[source], row["sha256"], row["y"]):
        raise ValueError("exclusion does not match annotation")
    del rules[key]
    return True


def dump(obj):
    return json.dumps(obj, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )


def stable(obj):
    return sha(dump(obj))


def load(path):
    return json.loads(Path(path).read_bytes())


def emit(path, obj):
    Path(path).write_bytes(dump(obj) + b"\n")


@dataclasses.dataclass(frozen=True)
class Source:
    source_id: str
    source_url: str
    source_version: str
    license: str
    sha256: str
    collection_method: str
    source_group: str
    application_group: str
    # Use the release date only for origin metadata. Never infer a request timestamp.
    released: str | None = None
    notes: str = ""

    def __post_init__(self):
        if any(not isinstance(a, str) or not a.strip() for a in dataclasses.astuple(self)[:8]):
            raise ValueError("missing source attribution")
        if len(self.sha256) != 64 or len(bytes.fromhex(self.sha256)) != 32:
            raise ValueError("invalid source sha256")


def frames(path, limit=128 << 20):
    """Yield row id, projection bit, raw offset and immutable original bytes."""
    with Path(path).open("rb") as f:
        i = 0
        while h := f.read(FRAME.size):
            if len(h) != FRAME.size:
                raise ValueError(f"short frame header at row {i}")
            idx, y, n = FRAME.unpack(h)
            if y > 1 or n > limit:
                raise ValueError(f"invalid frame at row {i}")
            offset = f.tell()
            data = f.read(n)
            if len(data) != n:
                raise ValueError(f"short frame body at row {i}")
            yield idx, y, offset, data
            i += 1


def annotation(
    role,
    container,
    name,
    start,
    encoded,
    normalized=None,
    *,
    occurrence=0,
    layers=(),
    label="benign",
    evidence=False,
    selector=None,
    **metadata,
):
    """All offsets address request bytes. Only the normalized bytes go in the decoded store."""
    normalized = encoded if normalized is None else normalized
    if occurrence < 0 or label not in LABELS:
        raise ValueError("invalid field metadata")
    item = {
        "role": role,
        "container": container,
        "name": name,
        "occurrence": occurrence,
        "raw_start": start,
        "raw_end": start + len(encoded),
        "encoded_length": len(encoded),
        "encoded_sha256": sha(encoded),
        "normalized_length": len(normalized),
        "normalized_sha256": sha(normalized),
        "encoding_depth": len(layers),
        "layers": list(layers),
        "changed": normalized != encoded,
        "field_label": label,
        "evidence": evidence,
    }
    if selector is not None:
        item["selector"] = selector
    return dict(item, **metadata), normalized


def check_field(raw, field, norm=None):
    """Check byte references and semantic metadata, including external review sidecars."""
    lo, hi = field["raw_start"], field["raw_end"]
    for key in (
        "raw_start",
        "raw_end",
        "occurrence",
        "encoding_depth",
        "encoded_length",
        "normalized_length",
    ):
        if type(field.get(key)) is not int or field[key] < 0:
            raise ValueError("invalid field offset, occurrence or length")
    if not field.get("role") or not field.get("container") or not isinstance(field.get("name"), str):
        raise ValueError("invalid field identity")
    if field.get("field_label") not in LABELS or type(field.get("evidence")) is not bool:
        raise ValueError("invalid field label")
    if not isinstance(field.get("layers"), list) or type(field.get("changed")) is not bool:
        raise ValueError("invalid conversion metadata")
    if "selector" in field:
        k = field["selector"]
        if (
            not isinstance(k.get("location"), str)
            or not isinstance(k.get("name"), str)
            or type(k.get("occurrence")) is not int
            or k["occurrence"] < 0
        ):
            raise ValueError("invalid HTTP selector")
    if not 0 <= lo <= hi <= len(raw):
        raise ValueError("field span outside frame")
    value = raw[lo:hi]
    if len(value) != field["encoded_length"] or sha(value) != field["encoded_sha256"]:
        raise ValueError("field bytes disagree with annotation")
    if norm is not None and (
        len(norm) != field["normalized_length"] or sha(norm) != field["normalized_sha256"]
    ):
        raise ValueError("normalized bytes disagree with annotation")
    changed = field["normalized_sha256"] != field["encoded_sha256"]
    if changed != field["changed"] or field["encoding_depth"] != len(field["layers"]):
        raise ValueError("field conversion metadata mismatch")


class Writer:
    """A manifest is published last. Failed or interrupted builds are never valid datasets."""

    def __init__(self, path, input_type, sources, *, version, split="development", replace=False):
        self.path = Path(path)
        self.kind, self.version, self.split = input_type, version, split
        if input_type not in INPUTS or split not in SPLITS or not version:
            raise ValueError("invalid corpus identity")
        self.replace = replace
        self.sources = {s.source_id: s for s in sources}
        if len(self.sources) != len(sources):
            raise ValueError("duplicate source id")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.files = ("bin", "jsonl", "normalized", "manifest.json")
        if not replace and any(self.filename(x).exists() for x in self.files):
            raise FileExistsError(self.path)
        self.seen = {}
        self.labels = collections.Counter()
        self.coverage = collections.Counter()
        self.duplicates = 0
        self.fields = 0
        self._stage = tempfile.TemporaryDirectory(dir=self.path.parent)

    def filename(self, ext):
        return self.path.with_name(f"{self.path.name}.{ext}")

    def temp(self, ext):
        return Path(self._stage.name) / self.filename(ext).name

    def __enter__(self):
        self.streams = [self.temp(x).open("wb") for x in self.files[:-1]]
        self.raw, self.side, self.dec = self.streams
        return self

    def add(
        self,
        data,
        *,
        source,
        original,
        label,
        confidence,
        application,
        template,
        parent,
        basis,
        fields=(),
        coverage="unspecified",
        decoded=None,
        metadata=None,
    ):
        """Return False for an exact duplicate. Conflicting labels require pre-audit."""
        if not isinstance(data, bytes) or label not in LABELS or coverage not in COVERAGE:
            raise ValueError("invalid row")
        if confidence not in CONFIDENCE:
            raise ValueError("unrecognized confidence")
        if not all((original, template, application, parent, basis)):
            raise ValueError("missing lineage")
        h = sha(data)
        if h in self.seen:
            if self.seen[h] != (label, original):
                raise ValueError("conflicting labels for identical bytes require an audit")
            self.duplicates += 1
            return False
        idx, y = len(self.seen), int(label == "attack")
        origin = self.sources[source]
        row = {
            "id": idx,
            "y": y,
            "sha256": h,
            "source_id": source,
            "input_type": self.kind,
            "split": self.split,
            "source_group": origin.source_group,
            "application_group": application,
            "template_group": template,
            "derivation_group": parent,
            "original_label": original,
            "reviewed_label": label,
            "label_confidence": confidence,
            "review_basis": basis,
            "expected_coverage": coverage,
            "raw_bytes": {"offset": self.raw.tell() + FRAME.size, "length": len(data)},
            "decoded_metadata": decoded or {},
            "field_annotations": [],
        }
        if metadata:
            row["metadata"] = metadata
        for fld, normalized in fields:
            check_field(data, fld, normalized)
            dst = dict(fld, normalized_offset=self.dec.tell())
            self.dec.write(normalized)
            row["field_annotations"].append(dst)
        self.side.write(dump(row) + b"\n")
        self.raw.write(FRAME.pack(idx, y, len(data)))
        self.raw.write(data)
        self.seen[h] = label, original
        self.coverage[coverage] += 1
        self.fields += len(fields)
        self.labels[label] += 1
        return True

    def __exit__(self, typ, value, tb):
        try:
            for stream in self.streams:
                stream.close()
            if typ is not None:
                return
            if not self.seen:
                raise ValueError("empty corpus")
            manifest = {
                "schema": SCHEMA,
                "version": self.version,
                "input_type": self.kind,
                "split": self.split,
                "rows": len(self.seen),
                "counts": dict(self.labels),
                "expected_coverage": dict(self.coverage),
                "fields": self.fields,
                "exact_duplicates_removed": self.duplicates,
                "frame_format": ">IBI",
                "y_projection": "1 iff reviewed_label is attack",
                "files": {
                    x: {"sha256": file_sha(self.temp(x)), "bytes": self.temp(x).stat().st_size}
                    for x in self.files[:-1]
                },
                "sources": {k: dataclasses.asdict(s) for k, s in self.sources.items()},
            }
            emit(self.temp("manifest.json"), manifest)
            for x in self.files:
                if self.replace:
                    os.replace(self.temp(x), self.filename(x))
                else:
                    os.link(self.temp(x), self.filename(x))
        finally:
            self._stage.cleanup()


def manifest(path):
    m = load(f"{path}.manifest.json")
    if m.get("schema") != SCHEMA or set(m["files"]) != {"bin", "jsonl", "normalized"}:
        raise ValueError("invalid corpus manifest")
    if m.get("frame_format") != ">IBI" or not m.get("version") or not m.get("sources") or not m.get("rows"):
        raise ValueError("invalid version, framing or missing corpus records")
    if m["input_type"] not in INPUTS or m["split"] not in SPLITS:
        raise ValueError("invalid corpus type or split")
    for k, v in m["sources"].items():
        if Source(**v).source_id != k:
            raise ValueError("source identifier mismatch")
    for ext, spec in m["files"].items():
        p = Path(f"{path}.{ext}")
        if p.stat().st_size != spec["bytes"] or file_sha(p) != spec["sha256"]:
            raise ValueError(f"{p.name} checksum mismatch")
    return m


def rows(path, *, validate=True):
    """Yield metadata and original bytes in lockstep. Always consume the iterator fully."""
    m = manifest(path) if validate else load(f"{path}.manifest.json")
    count, nfields = 0, 0
    labels, coverage = collections.Counter(), collections.Counter()
    with open(f"{path}.jsonl", "rb") as side, open(f"{path}.normalized", "rb") as decoded:
        for frame, line in zip(frames(f"{path}.bin"), side, strict=True):
            idx, y, off, raw = frame
            r = json.loads(line)
            if (
                type(r["id"]) is not int
                or type(r["y"]) is not int
                or r["id"] != idx
                or idx != count
                or r["y"] != y
                or y != int(r["reviewed_label"] == "attack")
            ):
                raise ValueError(f"misaligned corpus row {count}")
            if validate:
                if (
                    r["input_type"] != m["input_type"]
                    or r["split"] != m["split"]
                    or r["source_id"] not in m["sources"]
                ):
                    raise ValueError(f"invalid lineage at {count}")
                if r["source_group"] != m["sources"][r["source_id"]]["source_group"] or any(
                    not r.get(k)
                    for k in (
                        "application_group",
                        "template_group",
                        "derivation_group",
                        "original_label",
                        "review_basis",
                    )
                ):
                    raise ValueError(f"missing or conflicting origin at {count}")
                if (
                    r["reviewed_label"] not in LABELS
                    or r["expected_coverage"] not in COVERAGE
                    or r.get("label_confidence") not in CONFIDENCE
                ):
                    raise ValueError(f"invalid label or coverage at {count}")
                if r["sha256"] != sha(raw) or r["raw_bytes"] != {"offset": off, "length": len(raw)}:
                    raise ValueError(f"invalid raw bytes at {count}")
                for f in r["field_annotations"]:
                    if f["normalized_offset"] != decoded.tell():
                        raise ValueError("normalized byte offset mismatch")
                    size = f.get("normalized_length")
                    if (
                        type(size) is not int
                        or not 0 <= size <= m["files"]["normalized"]["bytes"] - decoded.tell()
                    ):
                        raise ValueError("invalid normalized length")
                    check_field(raw, f, decoded.read(size))
            count += 1
            nfields += len(r["field_annotations"])
            labels[r["reviewed_label"]] += 1
            coverage[r["expected_coverage"]] += 1
            yield r, raw
        if (
            count != m["rows"]
            or labels != m["counts"]
            or coverage != m["expected_coverage"]
            or nfields != m["fields"]
        ):
            raise ValueError("manifest counts mismatch")
        if validate and decoded.read(1):
            raise ValueError("trailing normalized bytes")
