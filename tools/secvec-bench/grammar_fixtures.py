"""Quarantine test answers and their descendants in imported grammar fixtures.

This operates on canonical open B05 records. A prefix is a diagnostic
candidate only. It needs a fresh parse, an independent tree comparison
and a separate overlap check. No source labels or trees carry over.
"""

import hashlib
import re
from collections import defaultdict
from typing import NamedTuple

import partitions


class Boundary(NamedTuple):
    end: int
    divider: int
    expected: int


_DIVIDER = re.compile(rb"(?m)^-{3,}[ \t]*\r?(?:\n|\Z)")
_TERM = re.compile(rb"\(([a-zA-Z_][\w.-]*)|(\))|[\w.-]+:|[ \r\n\t]+")


def boundary(raw):
    """Recover an unannotated Tree-sitter delimiter, preserving input bytes.

    Use the last longest line. Ignore shorter dividers in the input.
    Remove just the line ending immediately before the divider.
    """
    candidates = _DIVIDER.finditer(raw)
    line = max(candidates, key=lambda m: (len(m[0].rstrip()), m.start()), default=None)
    if line is None:
        return None
    end = line.start()
    if end and raw[end - 1] == 10:
        end -= 1
        if end and raw[end - 1] == 13:
            end -= 1
    return Boundary(end, line.start(), line.end())


def named_shape(text):
    """Compare named node kinds and nesting only, ignoring optional field names.

    Reject multiple roots, recovery annotations and unsupported syntax.
    This is not a validity oracle for the source language.
    """
    i = depth = 0
    field = False
    out = []
    while i < len(text):
        token = _TERM.match(text, i)
        if not token:
            return None
        i = token.end()
        if token[1]:
            if (not depth and out) or token[1] in (b"MISSING", b"UNEXPECTED"):
                return None
            out.append(token[1])
            depth += 1
            field = False
        elif token[2]:
            if not depth or field:
                return None
            depth -= 1
            out.append(None)
        elif token[0].endswith(b":"):
            if not depth or field:
                return None
            field = True
    return tuple(out) if out and not depth and not field else None


def _fragment(raw, parents):
    inside = answer = cross = False
    for source, cut in parents:
        if cut is None:
            inside |= raw in source
        else:
            inside |= source.find(raw, 0, cut.end) >= 0
            answer |= source.find(raw, cut.expected) >= 0
            start = source.find(raw, max(0, cut.end - len(raw) + 1))
            cross |= 0 <= start < cut.expected
    hits = [
        name
        for name, yes in (("input", inside), ("answer", answer), ("boundary", cross))
        if yes
    ]
    if len(hits) == 1:
        return hits[0]
    return "ambiguous" if hits else "unresolved"


def audit(registry, purpose, *, sources):
    """Yield original metadata, bytes, origin and optional cut, within a partition.

    Pass the source IDs of Tree-sitter test corpora. Use derivation
    membership and exact containment. Unresolved origins stay quarantined.
    """
    if purpose not in ("training_profile", "develop", "diagnose"):
        raise PermissionError("fixture inspection is restricted to open diagnostics")
    if not isinstance(sources, (set, frozenset)) or not sources:
        raise ValueError("explicit grammar fixture sources required")
    groups = defaultdict(list)
    for _, d, raw in registry.rows("B05", "payload", purpose):
        if d["source_id"] not in sources:
            continue
        p = d.get("provenance") or {}
        if p.get("origin_kind") != "parser_conformance_suite":
            raise ValueError("unexpected grammar fixture class")
        path = p.get("artifact_path") or ""
        parent = "/test/corpus/" in path
        if not parent and not path.startswith("ast_subnode/"):
            raise ValueError("unexpected grammar fixture path")
        if (
            d["partition"] != partitions.PURPOSES[purpose]
            or d["input_type"] != "payload"
            or d["sha256"] != hashlib.sha256(raw).hexdigest()
            or not raw
        ):
            raise ValueError("inconsistent grammar fixture")
        key = (d["source_id"], d["derivation_group"])
        if not all(key):
            raise ValueError("missing grammar fixture origin")
        groups[key].append((d, raw, parent, boundary(raw) if parent else None))

    for members in groups.values():
        parents = [(b, c) for _, b, parent, c in members if parent]
        for d, raw, parent, cut in members:
            if parent:
                kind = "combined" if cut else "source"
            else:
                kind = _fragment(raw, parents)
            yield d, raw, kind, cut


def diagnostic_input(raw, cut, parse_shape):
    """Return an unlabelled diagnostic prefix after an exact shape match.

    The callback parses only the candidate prefix and returns the parser's
    S-expression as bytes. Unsupported or mismatched trees fail closed.
    """
    if cut is None or cut != boundary(raw) or not cut.end:
        raise ValueError("invalid fixture boundary")
    expected = named_shape(raw[cut.expected :])
    if expected is None:
        raise ValueError("unsupported expected tree")
    source = raw[: cut.end]
    if named_shape(parse_shape(source)) != expected:
        raise ValueError("expected tree mismatch")
    return source
