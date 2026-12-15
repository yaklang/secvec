import unittest
from collections import Counter

import syntax_metrics as sm
from positions import (
    inner_origins,
    measure,
    measure_entity,
    structure_origins,
    wire_ranges,
)


def candidate(index, rank, component, a, b, **kw):
    return dict(
        index=index,
        rank=rank,
        component=component,
        wire_span=(a, b),
        bytes=b - a,
        truncated=False,
        **kw,
    )


def request(*fields):
    retained = [{"index": f["index"], "rank": f["rank"]} for f in fields if f["rank"]]
    return {
        "bytes": 20,
        "candidates": fields,
        "k": len(retained),
        "retained": retained,
        "incomplete": False,
        "review": False,
        "alert": False,
    }


def target(start, end, role="value"):
    return {"raw_start": start, "raw_end": end, "component": "value", "role": role}


class TestLocation(unittest.TestCase):
    def test_xml_attribute_offsets(self):
        # A quoted value is a subrange of the ranked body, never a
        # separately ranked field. The second value is empty.
        event = {
            "kind": 6,
            "languages": 1,
            "status": 1,
            "depth": 1,
            "escapes": 0,
            "span": [6, 8],
            "raw": [6, 8],
        }
        first = {"tag": 0, "depth": 1, "name_span": [3, 4], "value_span": [6, 8]}
        second = {"tag": 0, "depth": 1, "name_span": [10, 11], "value_span": [13, 13]}
        child = {
            "primary": 0,
            "observed": [True, False, False, False],
            "anchors": [event],
            "languages": [1, 0, 0, 0],
            "alternatives": [0] * 4,
            "status": [1, 0, 0, 0],
            "regions": [2, 0, 0, 0],
            "matched": [1, 0, 0, 0],
            "partial": [0] * 4,
            "unsupported": [0] * 4,
            "xml_attributes": [first, second],
            "xml_attribute_count": 2,
        }
        syntax = {
            "inner": child,
            "processed": [16, 0, 0, 0],
            "origins": {"events": [0] * 4, "anchors": []},
        }
        item = candidate(0, 1, "value", 4, 20, location="body", syntax=syntax)
        q = dict(request(item), mode="http")
        (a,) = inner_origins(q, item)
        self.assertEqual(a.wire, ((10, 12),))
        for role, exact in [
            ("xml_attribute_value", 1),
            ("xml_element_text", 0),
            ("value", 0),
        ]:
            _, (c,) = measure([target(10, 12, role)], q)
            self.assertEqual(
                (c["localized"], c["localized_retained"], c["retained"]),
                (exact, exact, 0),
            )
        for invalid in [
            {"value_span": [6, 7]},
            {"value_span": [4, 7]},
            {"value_span": [6, 16]},
            {"value_span": [True, 7]},
            {"depth": 0},
            {"name_span": [7, 9]},
            {"tag": 3},
        ]:
            child["xml_attributes"] = [dict(first, **invalid), second]
            with self.assertRaises(ValueError):
                inner_origins(q, item)
        child["xml_attributes"] = [first]
        with self.assertRaises(ValueError):
            inner_origins(q, item)

    def test_inner_scopes(self):
        event = {
            "kind": 1,
            "languages": 1,
            "status": 1,
            "depth": 2,
            "escapes": 0,
            "span": [1, 3],
            "raw": [2, 7],
        }
        child = {
            "primary": 1,
            "observed": [True, True, False, False],
            "anchors": [event],
            "languages": [0, 1, 0, 0],
            "alternatives": [0, 0, 0, 0],
            "status": [0, 1, 0, 0],
            "regions": [0, 1, 0, 0],
            "matched": [0, 1, 0, 0],
            "partial": [0, 0, 0, 0],
            "unsupported": [0, 0, 0, 0],
        }
        segment = {
            "span": [10, 18],
            "processed": [8, 4, 0, 0],
            "inner": child,
            "origins": {"events": [0] * 4, "anchors": []},
        }
        q = {"mode": "payload", "bytes": 18}
        (x,) = inner_origins(q, segment)
        self.assertEqual((x.span, x.raw, x.wire), ((1, 3), (2, 7), ((12, 17),)))
        for bad in (
            {"kind": 0},
            {"kind": 6},
            {"span": [1, 5]},
            {"raw": [1, 9]},
            {"languages": 2},
            {"depth": 33},
        ):
            child["anchors"] = [dict(event, **bad)]
            with self.assertRaises(ValueError):
                inner_origins(q, segment)
        for bad in (
            {"anchors": []},
            {"primary": True},
            {"partial": [0, 1, 0, 0]},
            {"observed": [True] * 3},
            {"excluded_base64": True},
        ):
            segment["inner"] = dict(child, anchors=[event])
            segment["inner"].update(bad)
            with self.assertRaises(ValueError):
                inner_origins(q, segment)
        segment["inner"] = dict(
            child, anchors=[event, event], matched=[0, 2, 0, 0], regions=[0, 2, 0, 0]
        )
        with self.assertRaises(ValueError):
            inner_origins(q, segment)

    def test_base64_join(self):
        a = {"track": 3, "language": 32, "role": 23, "depth": 0, "span": [7, 11]}
        segment = {
            "span": [10, 30],
            "processed": [20, 0, 0, 17],
            "origins": {
                "events": [0, 0, 0, 1],
                "anchors": [a],
                "base64_boundary": 8,
                "base64_repeated": True,
            },
        }
        q = {"mode": "payload", "bytes": 30}
        self.assertEqual(structure_origins(q, segment)[0].wire, ())
        a["raw"] = [0, 3]
        with self.assertRaises(ValueError):
            structure_origins(q, segment)
        a["span"] = [9, 11]
        self.assertEqual(structure_origins(q, segment)[0].wire, ((10, 13),))
        del segment["origins"]["base64_boundary"]
        with self.assertRaises(ValueError):
            structure_origins(q, segment)

    def test_composed_syntax_offsets(self):
        a = {
            "track": 1,
            "language": 1,
            "role": 3,
            "depth": 0,
            "span": [0, 1],
            "raw": [1, 4],
        }
        syntax = {
            "processed": [4, 2, 0, 0],
            "origins": {"events": [0, 1, 0, 0], "anchors": [a]},
        }
        f = {"bytes": 4, "location": "body", "entity_span": [0, 4], "syntax": syntax}
        q = {
            "mode": "http",
            "bytes": 20,
            "source_map": {
                "body_start": 3,
                "entity_bytes": 4,
                "dechunked": True,
                "chunks": [[6, 0, 2], [13, 2, 2]],
            },
        }
        (found,) = structure_origins(q, f)
        self.assertEqual(found.span, (0, 1))
        self.assertEqual(found.entity, (1, 4))
        self.assertEqual(found.wire, ((7, 8), (13, 15)))
        q["source_map"]["inflated"] = True
        self.assertEqual(structure_origins(q, f)[0].wire, ())
        f["wire_span"] = [6, 10]
        with self.assertRaises(ValueError):
            structure_origins(q, f)
        syntax["span"] = [11, 15]
        q = {"mode": "payload", "bytes": 20}
        self.assertEqual(structure_origins(q, syntax)[0].wire, ((12, 15),))
        del a["raw"]
        self.assertEqual(structure_origins(q, syntax)[0].wire, ())
        for k, v in [
            ("span", [0, 3]),
            ("raw", [-1, 0]),
            ("track", True),
            ("track", 0),
            ("track", 4),
            ("language", -1),
            ("depth", None),
        ]:
            syntax["origins"]["anchors"] = [dict(a, **{k: v})]
            with self.assertRaises(ValueError):
                structure_origins(q, syntax)
        syntax["origins"]["anchors"] = []
        with self.assertRaises(ValueError):
            structure_origins(q, syntax)

    def test_entity_and_wire_are_separate(self):
        f = candidate(0, 1, "value", 1, 5, location="body", entity_span=[0, 4])
        del f["wire_span"]
        q = request(f)
        q["source_map"] = {"body_start": 3, "entity_bytes": 4, "inflated": True}
        t = {"entity_start": 0, "entity_end": 4, "component": "value"}
        self.assertEqual(measure_entity([t], q)[0]["any_retained"], 1)
        self.assertEqual(measure([target(0, 4)], q)[0]["any_retained"], 0)
        self.assertEqual(wire_ranges(q, 0, 4), ())
        with self.assertRaises(ValueError):
            measure_entity([target(0, 4)], q)
        f["location"] = "query"
        with self.assertRaises(ValueError):
            measure_entity([t], q)

    def test_chunk_intervals(self):
        q = request()
        m = q["source_map"] = {
            "body_start": 3,
            "entity_bytes": 4,
            "dechunked": True,
            "chunks": [[6, 0, 2], [13, 2, 2]],
        }
        self.assertEqual(wire_ranges(q, 1, 4), ((7, 8), (13, 15)))
        self.assertEqual(wire_ranges(q, 0, 2), ((6, 8),))
        for bad in ([13, 3, 2], [7, 2, 2], [19, 2, 2], [13, 2, True], [13, 2, 1]):
            m["chunks"][1] = bad
            with self.assertRaises(ValueError):
                wire_ranges(q, 0, 1)
        q["source_map"] = {"body_start": 9, "entity_bytes": 11}
        self.assertEqual(wire_ranges(q, 2, 4), ((11, 13),))

    def test_coordinates_and_components(self):
        q = request(
            candidate(0, 0, "value", 3, 5),
            candidate(1, 2, "name", 3, 5),
            candidate(2, 3, "pair", 1, 6),
            candidate(3, 1, "value", 7, 9),
        )
        row, (a, b) = measure([target(3, 5), target(7, 9)], q)
        self.assertEqual(
            (a["admitted"], a["retained"], a["covered_retained"]), (1, 0, 1)
        )
        self.assertEqual((b["top1"], b["top3"]), (1, 1))
        self.assertEqual((row["any_retained"], row["all_retained"]), (1, 0))

    def test_absent_mapping_and_truncation(self):
        a = candidate(0, 1, "value", 3, 5)
        b = candidate(1, 2, "value", 3, 5)
        a["truncated"] = True
        del b["wire_span"]
        row, _ = measure([target(3, 5)], request(a, b))
        self.assertEqual((row["mapped"], row["any_covered"]), (1, 0))

    def test_xml_leaf_is_not_a_slot(self):
        q = request(candidate(0, 1, "value", 2, 11, syntax={"leaves": [[3, 6]]}))
        _, (a, b) = measure([target(5, 8, "xml_element_text"), target(5, 8)], q)
        self.assertEqual(
            (a["retained"], a["localized_retained"], b["localized"]), (0, 1, 0)
        )
        q["candidates"][0]["syntax"]["leaves"] = [[3, 10]]
        with self.assertRaises(ValueError):
            measure([target(5, 8, "xml_element_text")], q)

    def test_inconsistent_identity_or_rank(self):
        a = candidate(0, 1, "value", 1, 4)
        for b in (
            candidate(0, 2, "value", 4, 6),
            candidate(1, 1, "value", 4, 6),
            candidate(1, 3, "value", 4, 6),
            candidate(1, True, "value", 4, 6),
        ):
            with self.assertRaises(ValueError):
                measure([target(1, 4)], request(a, b))
        q = request(a)
        q["retained"][0]["index"] = False
        with self.assertRaises(ValueError):
            measure([target(1, 4)], q)

    def test_bad_intervals(self):
        a = candidate(0, 1, "value", 1, 4)
        for t in (
            [],
            [target(4, 4)],
            [target(3, 21)],
            [target(-1, 2)],
            [target(False, 4)],
        ):
            with self.assertRaises(ValueError):
                measure(t, request(a))
        a["bytes"] += 1
        with self.assertRaises(ValueError):
            measure([target(1, 4)], request(a))


class TestSyntax(unittest.TestCase):
    def test_nested_projection(self):
        outer = ("statement", 0, 12)
        mid = ("expression", 0, 12)
        child = ("reference", 2, 8)
        leaf = ("term", 4, 6)
        self.assertEqual(
            sm.parents([leaf, child, mid, outer, outer]), {(mid, child), (child, leaf)}
        )
        self.assertEqual(
            sm.parents([leaf, child, outer, mid]), {(outer, child), (child, leaf)}
        )

    def test_interval_scoring(self):
        h = Counter()
        sm.alignment(
            h,
            "token",
            {("a", 0, 3), ("a", 2, 5), ("b", 6, 7)},
            {("a", 0, 3), ("a", 2, 4), ("c", 6, 7)},
        )
        self.assertEqual(h["token_matched"], 1)
        self.assertEqual(h["token_span_matched"], 2)
        self.assertAlmostEqual(sm.ratios(h)["token"]["iou"], (1 + 2 / 3) / 3)
        self.assertEqual(sm.union_size([(2, 4), (3, 5), (1, 5), (8, 9)]), 5)

    def test_caps_and_roles(self):
        ast = {
            "ast_nodes": [{"start": i, "end": i + 1} for i in range(160)],
            "token_spans": [{"start": i, "end": i + 1} for i in range(128)],
        }
        self.assertEqual(sm.truncated_limits(ast, 200), (128, 128))
        self.assertEqual(sm.token_role("sql", "keyword_or"), "operator")
        self.assertEqual(sm.token_role("sql", "keyword_from"), "keyword")
        self.assertEqual(
            sm.leaves([("x", 0, 3), ("y", 0, 1), ("y", 1, 3)]),
            [("y", 0, 1), ("y", 1, 3)],
        )

    def test_evaluation(self):
        tok = [{"type": "number", "start": 1, "end": 2}]
        node = {"type": "array", "start": 0, "end": 3}
        ast = {
            "ast_nodes": [node],
            "token_spans": tok,
            "parent_child_relations": [],
            "expression_boundaries": [node],
            "string_comment_quote_spans": [],
            "error_nodes": [],
            "missing_nodes": [],
            "recovery_positions": [],
            "valid_parse_coverage": 1,
        }
        out = sm.evaluate(
            "json", ast, iter([("value", 1, 2), ("array", 0, 3)]), b"[1]", 0
        )
        self.assertEqual(
            (out["token_matched"], out["expression_matched"], out["node_matched"]),
            (1, 1, 1),
        )
        self.assertIsNone(sm.ratios(out)["parent"]["recall"])
        for event in [("value", 1, 4), ("value", True, 2)]:
            with self.assertRaises(ValueError):
                sm.evaluate("json", ast, [event], b"[1]", 0)
        for edges in [[(0, 0)], [(0, 1)], [(-1, 0)]]:
            with self.assertRaises(ValueError):
                sm.refs("json", dict(ast, parent_child_relations=edges), 3)
