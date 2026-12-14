"""Score offline content location independently of a request verdict.

The target is a known half-open interval in one coordinate system. A broad
region covering a target earns containment only. A missing map cannot
earn credit by text, decoder output length or field name. Multiple copies
within a single input are scored independently.
"""

from collections import Counter
from typing import NamedTuple


def _interval(a, b, n):
    if type(a) is not int or type(b) is not int or not 0 <= a < b <= n:
        raise ValueError("invalid field coordinates")
    return (a, b)


def _entity_map(replay):
    size = replay["bytes"]
    m = replay.get("source_map")
    if type(size) is not int or size < 0 or not isinstance(m, dict):
        raise ValueError("missing transport coordinates")
    n, start = m.get("entity_bytes"), m.get("body_start")
    if type(n) is not int or n < 0 or type(start) is not int or not 0 <= start <= size:
        raise ValueError("invalid entity coordinates")
    for k in (
        "dechunked",
        "inflated",
        "transcoded",
        "trusted_content",
        "chunk_map_limited",
    ):
        if type(m.get(k, False)) is not bool:
            raise ValueError("invalid transport flag")
    chunks = m.get("chunks", [])
    if not isinstance(chunks, list) or len(chunks) > 256:
        raise ValueError("invalid chunk map")
    transfer, last = 0, start
    for chunk in chunks:
        if (
            not isinstance(chunk, list)
            or len(chunk) != 3
            or any(type(x) is not int for x in chunk)
        ):
            raise ValueError("invalid chunk tuple")
        a, i, length = chunk
        if i != transfer or length < 1 or a <= last or a + length > size:
            raise ValueError("invalid chunk order or length")
        transfer += length
        last = a + length
    if m.get("chunk_map_limited") and len(chunks) != 256:
        raise ValueError("inconsistent chunk limit")
    if chunks and not m.get("dechunked"):
        raise ValueError("chunk map without transfer decoding")
    if not (m.get("inflated") or m.get("transcoded")):
        if not m.get("dechunked"):
            if n != size - start:
                raise ValueError("inconsistent direct body length")
        elif transfer > n or (transfer != n and not m.get("chunk_map_limited")):
            raise ValueError("inconsistent transfer length")
    return m


def wire_ranges(replay, start, end):
    """Project an entity interval onto supplied byte ranges, or return ().

    Validate the entire bounded map before awarding any credit. Compressed
    and transcoded intervals must never be compared to raw annotations.
    """
    m = _entity_map(replay)
    _interval(start, end, m["entity_bytes"])
    if m.get("inflated") or m.get("transcoded"):
        return ()
    if not m.get("dechunked"):
        offset = m["body_start"]
        return ((offset + start, offset + end),)
    parts = []
    for wire, pos, n in m.get("chunks", []):
        a, b = max(start, pos), min(end, pos + n)
        if a < b:
            parts.append((wire + a - pos, wire + b - pos))
        if pos + n >= end:
            return tuple(parts)
    return ()


class Origin(NamedTuple):
    """One retained event with distinct coordinates. Empty means unavailable."""

    track: int
    language: int
    role: int
    depth: int
    span: tuple
    raw: tuple
    entity: tuple
    wire: tuple


class InnerOrigin(NamedTuple):
    """A retained region. Languages is a bit mask in the primary view."""

    track: int
    kind: int
    languages: int
    depth: int
    status: int
    escapes: int
    span: tuple
    raw: tuple
    entity: tuple
    wire: tuple


def _pair(v, size):
    if not isinstance(v, (list, tuple)) or len(v) != 2:
        raise ValueError("expected a pair of offsets")
    return _interval(*v, size)


def _events(syntax, n):
    origins = syntax.get("origins")
    if not isinstance(origins, dict):
        raise TypeError("missing structure evidence")
    events = origins["events"]
    processed = syntax["processed"]
    if (
        any(
            not isinstance(v, list)
            or len(v) != 4
            or any(type(x) is not int or x < 0 for x in v)
            for v in (events, processed)
        )
        or processed[0] > n
    ):
        raise ValueError("invalid track counts")
    split = origins.get("base64_boundary", 0)
    repeated = origins.get("base64_repeated", False)
    if (
        type(split) is not int
        or not 0 <= split <= 510
        or type(repeated) is not bool
        or (repeated and not split)
    ):
        raise ValueError("invalid Base64 join")
    counts = [0] * 4
    rows = origins["anchors"]
    if not isinstance(rows, list) or len(rows) > 32:
        raise ValueError("invalid retained event count")
    for a in rows:
        k = a["track"]
        if type(k) is not int or not 0 <= k < 4:
            raise ValueError("unknown structure track")
        counts[k] += 1
        span = _pair(a["span"], processed[k])
        raw = _pair(a["raw"], n) if "raw" in a else ()
        if k == 0 and raw != span:
            raise ValueError("raw event changed coordinates")
        if k == 3 and bool(raw) == bool(split and span[0] <= split < span[1]):
            raise ValueError("inconsistent Base64 projection")
        if any(
            type(a[x]) is not int or not 0 <= a[x] <= 255
            for x in ("language", "role", "depth")
        ):
            raise ValueError("invalid structure event")
        yield a, k, span, raw
    if counts != [min(8, v) for v in events]:
        raise ValueError("inconsistent retained event count")


def _scope(replay, item):
    size = replay["bytes"]
    if type(size) is not int or size < 0:
        raise ValueError("invalid input size")
    entity = direct = ()
    if replay["mode"] == "payload":
        direct = _pair(item["span"], size)
        n = direct[1] - direct[0]
        syntax = item
    elif replay["mode"] == "http":
        n = item["bytes"]
        if type(n) is not int or n < 0:
            raise ValueError("invalid field size")
        syntax = item["syntax"]
        if "wire_span" in item:
            direct = _pair(item["wire_span"], size)
        if "entity_span" in item:
            if item["location"] != "body":
                raise ValueError("entity offset outside body")
            entity = _pair(item["entity_span"], _entity_map(replay)["entity_bytes"])
        for bounds in (direct, entity):
            if bounds and bounds[1] - bounds[0] != n:
                raise ValueError("inconsistent field size")
    else:
        raise ValueError("unknown replay mode")
    return n, syntax, entity, direct


def _lift(replay, entity, direct, raw):
    local = wire = ()
    if raw:
        x, y = raw
        if entity:
            local = (entity[0] + x, entity[0] + y)
            wire = wire_ranges(replay, *local)
        if direct:
            exact = ((direct[0] + x, direct[0] + y),)
            if entity and wire != exact:
                raise ValueError("conflicting wire and entity coordinates")
            wire = exact
    return local, wire


def structure_origins(replay, item):
    """Map observed examples, including partial prefixes. No absence claims.

    Pass one HTTP candidate or one payload segment. The local raw interval
    never moves between fields. Only an exact coordinate map can supply wire
    offsets. A payload segment's wire is the enclosing payload document.
    """
    n, syntax, entity, direct = _scope(replay, item)
    out = []
    for a, k, span, raw in _events(syntax, n):
        local, wire = _lift(replay, entity, direct, raw)
        out.append(
            Origin(k, a["language"], a["role"], a["depth"], span, raw, local, wire)
        )
    return out


def _attribute_values(syntax, size):
    """Validate sampled, raw, quoted XML fields, including empty values."""
    child = syntax.get("inner", {})
    count = child.get("xml_attribute_count", 0)
    rows = child.get("xml_attributes", [])
    if type(count) is not int or not 0 <= count <= 65535:
        raise ValueError("invalid XML attribute count")
    if not isinstance(rows, list) or len(rows) != min(4, count):
        raise ValueError("missing XML attribute evidence")
    if not count:
        return []
    n = syntax["processed"][0]
    if type(n) is not int or not 0 <= n <= size or count > child["regions"][0]:
        raise ValueError("inconsistent XML attribute coverage")
    values = []
    previous_tag, end = -1, 0
    for a in rows:
        tag, depth = a["tag"], a["depth"]
        lo, hi = _pair(a["name_span"], n)
        value = a["value_span"]
        if (
            type(tag) is not int
            or not 0 <= tag < lo
            or tag < previous_tag
            or tag != previous_tag
            and tag < end
            or type(depth) is not int
            or not 1 <= depth <= 33
            or lo < end
            or not isinstance(value, (list, tuple))
            or len(value) != 2
            or any(type(x) is not int for x in value)
            or not hi + 2 <= value[0] <= value[1] < n
        ):
            raise ValueError("invalid XML attribute span")
        previous_tag, end = tag, value[1] + 1
        values.append(tuple(value))
    return values


def inner_origins(replay, item):
    """Validate child observations from -inner-languages and -structure-evidence.

    Each returned interval excludes its enclosing delimiters. Distinct
    sources in a joined Base64 projection cannot supply a primary region.
    """
    n, syntax, entity, direct = _scope(replay, item)
    child = syntax.get("inner")
    if not isinstance(child, dict):
        raise TypeError("missing inner observation")
    # Validate outer coordinates, including the synthetic Base64 boundary.
    for _ in _events(syntax, n):
        pass
    k, seen = child["primary"], child["observed"]
    if (
        type(k) is not int
        or not 0 <= k < 4
        or not isinstance(seen, list)
        or len(seen) != 4
        or any(type(v) is not bool for v in seen)
        or not seen[k]
        or not seen[0]
    ):
        raise ValueError("invalid inner primary")
    for key in (
        "languages",
        "alternatives",
        "regions",
        "matched",
        "partial",
        "unsupported",
        "status",
    ):
        seq = child[key]
        cap = 127 if key in ("languages", "alternatives") else 65535
        if (
            not isinstance(seq, list)
            or len(seq) != 4
            or any(
                type(v) is not int or not 0 <= v <= cap or v and not seen[i]
                for i, v in enumerate(seq)
            )
        ):
            raise ValueError("invalid inner track counters")
    for i in range(4):
        if (
            child["matched"][i] + child["partial"][i] > child["regions"][i]
            or child["unsupported"][i] > child["partial"][i]
            or bool(child["languages"][i]) != bool(child["matched"][i])
            or child["languages"][i] & child["alternatives"][i]
        ):
            raise ValueError("inconsistent inner observation")
    attributes = _attribute_values(syntax, n)
    rows = child.get("anchors", [])
    if not isinstance(rows, list) or len(rows) != min(4, child["matched"][k]):
        raise ValueError("missing inner evidence")
    split = syntax["origins"].get("base64_boundary", 0)
    excluded = child.get("excluded_base64", False)
    if (
        type(excluded) is not bool
        or excluded
        and (not split or not seen[3] or child["regions"][3])
        or k == 3
        and (excluded or split and not syntax["origins"].get("base64_repeated"))
    ):
        raise ValueError("joined Base64 sources")
    out = []
    end = 0
    for a in rows:
        for key, low, high in (
            ("languages", 1, 127),
            ("kind", 1, 6),
            ("depth", 0, 32),
            ("escapes", 0, 65535),
            ("status", 0, 65535),
        ):
            if type(a[key]) is not int or not low <= a[key] <= high:
                raise ValueError("invalid inner span metadata")
        span = _pair(a["span"], syntax["processed"][k])
        raw = _pair(a["raw"], n) if "raw" in a else ()
        # The attribute and the grammar samples have independent caps.
        # A retained match can belong to an evicted attribute. Only raw
        # primary anchors share coordinates with the attribute sample.
        if a["kind"] == 6 and (
            replay["mode"] != "http"
            or item["location"] != "body"
            or k == 0
            and child.get("xml_attribute_count", 0) <= 4
            and span not in attributes
        ):
            raise ValueError("misplaced XML attribute evidence")
        if (
            span[0] < end
            or a["languages"] & ~child["languages"][k]
            or k == 0
            and raw != span
            or k == 3
            and (not raw or split and span[1] > split)
        ):
            raise ValueError("invalid inner span")
        end = span[1]
        local, wire = _lift(replay, entity, direct, raw)
        out.append(
            InnerOrigin(
                k,
                a["kind"],
                a["languages"],
                a["depth"],
                a["status"],
                a["escapes"],
                span,
                raw,
                local,
                wire,
            )
        )
    return out


def measure(targets, replay):
    """Score original request offsets only, preserving the wire baseline."""
    return _measure(targets, replay, replay["bytes"], "wire_span", "raw")


def measure_entity(targets, replay):
    """Score independently annotated, transfer/content/charset decoded bytes.

    Callers must match the original input and decoded entity to their
    reference first. Names and lengths are insufficient for alignment.
    """
    m = _entity_map(replay)
    return _measure(targets, replay, m["entity_bytes"], "entity_span", "entity")


def _measure(targets, replay, n, span, prefix):
    if type(n) is not int or n < 0:
        raise ValueError("invalid input length")
    fields = replay["candidates"]
    seen = set()
    mapped = []
    for f in fields:
        i = f["index"]
        if type(i) is not int or i < 0 or i in seen:
            raise ValueError("invalid or duplicate field index")
        if type(f["rank"]) is not int or f["rank"] < 0:
            raise ValueError("invalid field rank")
        seen.add(i)
        if span in f:
            if span == "entity_span" and f.get("location") != "body":
                raise ValueError("entity offset outside body")
            a, b = _interval(*f[span], n)
            if type(f["bytes"]) is not int or b - a != f["bytes"]:
                raise ValueError("mapping must preserve field length")
            mapped.append((a, b, f))
    ranks = {f["index"]: f["rank"] for f in fields if f["rank"]}
    if (
        type(replay["k"]) is not int
        or len(ranks) != replay["k"]
        or len(replay["retained"]) != replay["k"]
        or any(
            type(f["index"]) is not int or type(f["rank"]) is not int
            for f in replay["retained"]
        )
        or sorted(ranks.values()) != list(range(1, replay["k"] + 1))
        or ranks != {f["index"]: f["rank"] for f in replay["retained"]}
    ):
        raise ValueError("inconsistent field ordering")
    result = []
    for t in targets:
        a, b = _interval(t.get(prefix + "_start"), t.get(prefix + "_end"), n)
        matches = []
        overlaps = []
        leaves = []
        for x, y, f in mapped:
            if f["truncated"] or f["component"] != t["component"]:
                continue
            if (a, b) == (x, y):
                matches.append(f)
            if x <= a and b <= y:
                overlaps.append(f)
                if t.get("role") == "xml_element_text" and "syntax" in f:
                    for lo, hi in f["syntax"].get("leaves", []):
                        _interval(lo, hi, y - x)
                        if (lo + x, hi + x) == (a, b):
                            leaves.append(f)
                if (
                    t.get("role") == "xml_attribute_value"
                    and f.get("location") == "body"
                    and "xml_attributes" in f.get("syntax", {}).get("inner", {})
                    and (a - x, b - x) in _attribute_values(f["syntax"], y - x)
                ):
                    leaves.append(f)
        # Pair regions can carry value evidence, but are not exact localizations.
        for x, y, f in mapped:
            if (
                f["component"] == "pair"
                and t["component"] != "pair"
                and not f["truncated"]
                and x <= a
                and b <= y
            ):
                overlaps.append(f)
        rank = min((f["rank"] for f in matches if f["rank"]), default=0)
        result.append(
            Counter(
                slots=1,
                admitted=int(bool(matches)),
                retained=int(bool(rank)),
                top1=int(rank == 1),
                top3=int(0 < rank <= 3),
                covered=int(bool(overlaps)),
                covered_retained=int(any(f["rank"] for f in overlaps)),
                # An exact subrange inside a retained XML field is not a
                # separately ranked field. Preserve both denominators.
                localized=int(bool(matches or leaves)),
                localized_retained=int(bool(rank) or any(f["rank"] for f in leaves)),
            )
        )
    if not result:
        raise ValueError("no target locations")
    summary = Counter(
        rows=1,
        candidates=len(fields),
        mapped=len(mapped),
        selected=len(ranks),
        incomplete=int(replay["incomplete"]),
        review=int(replay["review"]),
        alert=int(replay["alert"]),
    )
    for key in result[0]:
        if key == "slots":
            continue
        summary["any_" + key] = int(any(r[key] for r in result))
        summary["all_" + key] = int(all(r[key] for r in result))
    return summary, result
