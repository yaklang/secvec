"""Score offline content location independently of a request verdict.

The target is a known half-open interval in the request bytes. A broad
region covering a target earns containment only. A missing map cannot
earn credit by text, decoder output length or field name. Multiple copies
within a single input are scored independently.
"""

from collections import Counter


def _interval(a, b, n):
    if type(a) is not int or type(b) is not int or not 0 <= a < b <= n:
        raise ValueError("invalid field coordinates")
    return (a, b)


def measure(targets, replay):
    n = replay["bytes"]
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
        if "wire_span" in f:
            a, b = _interval(*f["wire_span"], n)
            if type(f["bytes"]) is not int or b - a != f["bytes"]:
                raise ValueError("wire mapping must preserve field length")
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
        a, b = _interval(t["raw_start"], t["raw_end"], n)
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
