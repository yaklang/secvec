"""Offline equivalence tests for bounded syntax projections.

A node match needs both a compatible role and the exact half-open span.
Projected parents are the nearest strictly wider projected ancestors.
Transitions require both consecutive projected token identities. Omitted
roles and reference caps are counted, never extrapolated to hidden tails.
"""

from collections import Counter, defaultdict
from itertools import pairwise

# Classify grammar productions, not input spellings. Unmapped productions
# are outside the local observer's claims.
NODES = {
    "sql": {
        "clause": "select from where having join group_by order_by limit insert update delete returning union",
        "statement": "statement",
        "call": "invocation",
        "reference": "field all_fields object_reference relation",
        "expression": "select_expression binary_expression unary_expression parenthesized_expression",
        "term": "term",
    },
    "javascript": {
        "call": "call_expression",
        "member": "member_expression subscript_expression",
        "arguments": "arguments",
        "expression": "binary_expression assignment_expression parenthesized_expression augmented_assignment_expression",
        "block": "statement_block",
        "array": "array",
        "object": "object",
        "pair": "pair",
        "statement": "expression_statement lexical_declaration variable_declaration return_statement if_statement",
    },
    "html": {
        "tag_open": "start_tag",
        "tag_close": "end_tag",
        "tag_empty": "self_closing_tag",
        "attribute": "attribute",
        "quoted_attribute_value": "quoted_attribute_value",
        "element": "element",
        "script_element": "script_element",
        "style_element": "style_element",
    },
    "json": {"object": "object", "pair": "pair", "array": "array"},
    "css": {
        "selector": "selectors",
        "block": "block",
        "call": "call_expression",
        "arguments": "arguments",
        "rule": "rule_set",
        "declaration": "declaration",
    },
}
TOKENS = {
    "sql": {
        "literal": "literal",
        # token_role maps the grammar's keyword_* productions dynamically.
        "keyword": "",
        "identifier": "identifier",
        "parameter": "parameter",
        "comment": "comment marginalia",
    },
    "javascript": {
        "identifier": "identifier property_identifier shorthand_property_identifier",
        "literal": "number string_fragment true false null undefined",
        "comment": "comment",
        "escape": "escape_sequence",
        "keyword": "let const var function return if switch while for catch new class else async await typeof throw import export yield instanceof",
    },
    "html": {
        "tag_name": "tag_name",
        "text": "text",
        "raw_text": "raw_text",
        "entity": "entity",
        "comment": "comment",
        "doctype": "doctype",
        "attribute_name": "attribute_name",
        "attribute_value": "attribute_value",
        "syntax": "=",
    },
    "json": {
        "value": "number true false null",
        "string_content": "string_content",
        "escape": "escape_sequence",
    },
    "css": {
        "property": "property_name",
        "value": "integer_value float_value color_value plain_value",
        "identifier": "function_name",
        "comment": "comment",
    },
}
for lang, table in TOKENS.items():
    table["delimiter"] = {
        "html": "< </ > /> \" '",
        "sql": "( ) , ; .",
        "json": '{ } [ ] , : "',
        "javascript": "( ) [ ] { } ; . , : \" ' `",
        "css": "{ } ( ) : , ;",
    }[lang]
    if lang in ("sql", "javascript"):
        table["operator"] = (
            "= == === != !== < > <= >= <> + - * / % | & && || ^ ! => || ?? ~"
        )


def invert(tables):
    return {
        l: {name: r for r, s in t.items() for name in s.split()}
        for l, t in tables.items()
    }


NODE_ROLE = invert(NODES)
TOKEN_ROLE = invert(TOKENS)
BOUNDARIES = {
    "sql": {"reference", "clause", "expression", "call"},
    "javascript": {"call", "member", "expression", "object", "pair", "array"},
    "html": {"attribute", "element", "script_element", "style_element"},
    "css": {"selector", "rule", "declaration", "call"},
    "json": {"pair", "object", "array"},
}


def token_role(lang, kind):
    if lang == "sql" and kind.startswith("keyword_"):
        return (
            "operator"
            if kind
            in {"keyword_and", "keyword_or", "keyword_like", "keyword_in", "keyword_is"}
            else "keyword"
        )
    return TOKEN_ROLE[lang].get(kind)


def score(h, key, expected, observed):
    h[key + "_reference"] += len(expected)
    h[key + "_observed"] += len(observed)
    h[key + "_matched"] += len(expected & observed)


def spans(items):
    return {(x, y) for _, x, y in items}


def union_size(items):
    n = end = 0
    for a, b in sorted(items):
        n += max(0, b - max(end, a))
        end = max(end, b)
    return n


def alignment(h, key, expected, observed):
    score(h, key, expected, observed)
    score(h, key + "_span", spans(expected), spans(observed))
    # Match exact pairs first and then greedily consume remaining
    # intersecting same-role pairs by descending IoU, with stable ties.
    used, seen = set(), set()
    available = []
    by_role = defaultdict(list)
    for item in observed - expected:
        by_role[item[0]].append(item)
    for a in expected - observed:
        for b in by_role[a[0]]:
            width = min(a[2], b[2]) - max(a[1], b[1])
            if width > 0:
                available.append((-width / (max(a[2], b[2]) - min(a[1], b[1])), a, b))
    iou = float(len(expected & observed))
    for neg, a, b in sorted(available):
        if a in used or b in seen:
            continue
        iou -= neg
        used.add(a)
        seen.add(b)
    h[key + "_iou_sum"] += iou
    h[key + "_iou_n"] += max(len(expected), len(observed))


def parents(nodes):
    # Online events close in child-first order. Equal intervals make a
    # direct parent ambiguous, so project to the next strictly larger one.
    # For several roles closing over exactly the same parent span,
    # prefer the first closing (innermost) one. Do not sort by role name.
    ordered = tuple(dict.fromkeys(nodes))
    edges = set()
    for child in ordered:
        a, b = child[1:]
        choices = [
            (hi - lo, i)
            for i, (_, lo, hi) in enumerate(ordered)
            if lo <= a < b <= hi and (lo, hi) != (a, b)
        ]
        if choices:
            _, i = min(choices)
            edges.add((ordered[i], child))
    return edges


def refs(lang, ast, limit):
    nodes = ast["ast_nodes"]
    parent = {}
    for i, j in ast["parent_child_relations"]:
        if (
            type(i) is not int
            or type(j) is not int
            or not 0 <= i < j < len(nodes)
            or j in parent
        ):
            raise ValueError("non-tree reference edge")
        parent[j] = i
    keep = {}
    for i, n in enumerate(nodes):
        if not 0 <= n["start"] < n["end"] <= limit:
            continue
        k = n["type"]
        r = NODE_ROLE[lang].get(k)
        if (
            lang == "sql"
            and k == "term"
            and i in parent
            and nodes[parent[i]]["type"] == "invocation"
        ):
            r = "argument"
        if r:
            keep[i] = (r, n["start"], n["end"])
    edges = set()
    for i, child in keep.items():
        j = i
        while j in parent:
            j = parent[j]
            if j in keep and keep[j][1:] != child[1:]:
                edges.add((keep[j], child))
                break
    return set(keep.values()), edges


def leaves(items):
    # For an outer quoted string and its components use lexical leaves.
    # Never count two overlapping items as adjacent lexical transitions.
    out = []
    end = 0
    for item in sorted(items, key=lambda e: (e[2], -e[1], e[0])):
        if item[1] >= end:
            out.append(item)
            end = item[2]
    return out


def truncated_limits(ast, n):
    tokens = ast["token_spans"]
    nodes = ast["ast_nodes"]
    tok_limit = tokens[-1]["end"] if len(tokens) >= 128 else n
    node_limit = n
    if len(nodes) >= 160:
        # Last preorder start is a conservative end for observed descendants.
        node_limit = min(tok_limit, nodes[-1]["start"])
    return tok_limit, node_limit


def evaluate(lang, ast, predicted, raw, flags, *, uncapped=False):
    """Compare one valid reference with an ordered (role,from,to) trace."""
    if lang not in NODES:
        raise ValueError("unsupported grammar")
    predicted = tuple(predicted)
    h = Counter(rows=1)
    length = len(raw)
    tok_limit, node_limit = (
        (length, length) if uncapped else truncated_limits(ast, length)
    )
    h["token_censored"] += tok_limit < length
    h["node_censored"] += node_limit < length
    h["bytes"] += length
    h["scored_token_bytes"] += tok_limit
    h["scored_node_bytes"] += node_limit
    for _, a, b in predicted:
        if type(a) is not int or type(b) is not int or not 0 <= a < b <= length:
            raise ValueError("invalid projected span")
    tokens = ast["token_spans"]
    for field in [
        "ast_nodes",
        "token_spans",
        "expression_boundaries",
        "string_comment_quote_spans",
        "error_nodes",
    ]:
        for e in ast[field]:
            if (
                type(e["start"]) is not int
                or type(e["end"]) is not int
                or not 0 <= e["start"] <= e["end"] <= length
            ):
                raise ValueError("invalid reference span")
    gold_tokens = set()
    for t in tokens:
        r = token_role(lang, t["type"])
        if t["start"] < t["end"] <= tok_limit:
            h["token_total"] += 1
            if r:
                gold_tokens.add((r, t["start"], t["end"]))
    lexical = TOKENS[lang].keys()
    cand_tokens = leaves(
        {x for x in predicted if x[0] in lexical and x[2] <= tok_limit}
    )
    alignment(h, "token", gold_tokens, set(cand_tokens))
    refbytes = union_size(spans(gold_tokens))
    predbytes = union_size(spans(cand_tokens))
    h["ref_token_bytes"] += refbytes
    h["projected_token_bytes"] += predbytes
    h["covered_token_bytes"] += (
        refbytes + predbytes - union_size(spans(gold_tokens) | spans(cand_tokens))
    )
    # The reference exposes up to 64 transitions, even for longer input.
    end = (
        min(tok_limit, tokens[64]["end"])
        if not uncapped and len(tokens) > 65
        else tok_limit
    )

    def links(tok):
        return set(pairwise(x for x in tok if x[2] <= end))

    score(h, "transition", links(leaves(gold_tokens)), links(cand_tokens))
    gold_nodes, edges = refs(lang, ast, node_limit)
    eligible = set(NODES[lang])
    if lang == "sql":
        eligible.add("argument")
    cand_nodes = {e for e in predicted if e[0] in eligible and e[2] <= node_limit}
    h["node_total"] += sum(
        t["start"] < t["end"] <= node_limit for t in ast["ast_nodes"]
    )
    alignment(h, "node", gold_nodes, cand_nodes)
    score(h, "parent", edges, parents(e for e in predicted if e in cand_nodes))
    bounds = BOUNDARIES[lang]
    expected = {
        (t["start"], t["end"])
        for t in ast["expression_boundaries"]
        if NODE_ROLE[lang].get(t["type"]) in bounds
        and t["start"] < t["end"] <= node_limit
    }
    score(h, "expression", expected, spans(e for e in cand_nodes if e[0] in bounds))

    # Count the outer quoted range once, independently of inner fragments.
    # The SQL reference labels numbers as literals too. JSON values and
    # JavaScript keys alone do not establish a quote.
    def quoted(a, b):
        return b - a >= 2 and raw[a] in b"'\"`" and raw[b - 1] == raw[a]

    for group, types, roles in [
        (
            "quote",
            {
                "string",
                "quoted_attribute_value",
                "template_string",
                "literal",
                "string_value",
            },
            {"literal", "quoted_attribute_value", "key", "value"},
        ),
        ("comment", {"comment", "marginalia"}, {"comment"}),
    ]:
        gold = {
            (t["start"], t["end"])
            for t in ast["string_comment_quote_spans"]
            if t["type"] in types
            and t["start"] < t["end"] <= node_limit
            and (group != "quote" or quoted(t["start"], t["end"]))
        }
        got = spans(
            e
            for e in predicted
            if e[0] in roles
            and e[2] <= node_limit
            and (group != "quote" or quoted(e[1], e[2]))
        )
        score(h, group, gold, got)
    expected = set(ast["recovery_positions"])
    if not all(type(i) is int and 0 <= i <= length for i in expected):
        raise ValueError("bad recovery position")
    got = {i for role, i, _ in predicted if role == "recovery"}
    score(h, "recovery", expected, got)
    anomalous = bool(ast["missing_nodes"] or ast["error_nodes"] or expected)
    reported = bool(flags & 10)
    h["imperfect_reference"] += anomalous
    h["imperfect_observed"] += reported
    h["imperfect_matched"] += reported and anomalous
    h["observation_limited"] += bool(flags & 240)
    h["reference_valid_ratio_sum"] += ast["valid_parse_coverage"]
    errors = {(e["start"], e["end"]) for e in ast["error_nodes"]}
    h["reference_uncovered_bytes"] += union_size(errors)
    h["reference_valid_union_sum"] += 1 - union_size(errors) / max(1, length)
    return h


def ratios(h):
    out = {}

    def div(m, n):
        return m / n if n else None

    for k, v in h.items():
        if not k.endswith("_matched"):
            continue
        name = k[:-8]
        pred = h[name + "_observed"]
        gold = h[name + "_reference"]
        out[name] = {
            "matches": v,
            "observed": pred,
            "reference": gold,
            "precision": div(v, pred),
            "recall": div(v, gold),
            "f1": div(2 * v, pred + gold),
        }
        if name + "_iou_n" in h:
            out[name]["iou"] = div(h[name + "_iou_sum"], h[name + "_iou_n"])
    for code, m, n in [
        ("covered_reference_bytes", "covered_token_bytes", "ref_token_bytes"),
        ("observer_token_density", "projected_token_bytes", "scored_token_bytes"),
        ("comparable_node_fraction", "node_reference", "node_total"),
        ("comparable_token_fraction", "token_reference", "token_total"),
        ("teacher_valid_ratio", "reference_valid_ratio_sum", "rows"),
        ("teacher_valid_union_ratio", "reference_valid_union_sum", "rows"),
    ]:
        out[code] = div(h[m], h[n])
    return out
