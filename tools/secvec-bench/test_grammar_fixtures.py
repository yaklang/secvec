import hashlib
import unittest
from unittest.mock import Mock

import grammar_fixtures as gf


def item(raw, child=False, group="g1"):
    return (
        0,
        {
            "sha256": hashlib.sha256(raw).hexdigest(),
            "partition": "development",
            "input_type": "payload",
            "derivation_group": group,
            "source_id": "example",
            "provenance": {
                "origin_kind": "parser_conformance_suite",
                "artifact_path": "ast_subnode/x" if child else "parser/test/corpus/x",
            },
        },
        raw,
    )


class Fixtures(unittest.TestCase):
    def test_bytes(self):
        for source in (b"a", b"\x00\xff  ", b"a\r\n", b"---\ntext", b"-----\ntext"):
            raw = source + b"\r\n----- \r\n(root value: (word))\n"
            cut = gf.boundary(raw)
            parse = Mock(return_value=b"(root\n(word) )")
            self.assertEqual(gf.diagnostic_input(raw, cut, parse), source)
            parse.assert_called_once_with(source)
        self.assertIsNone(gf.boundary(b"foo---\n--\n"))
        raw = b"a\n-----\nb\n---\n(root)"
        self.assertEqual(gf.boundary(raw).end, 1)

    def test_shape_guard(self):
        for expr in (
            b"(x",
            b"(x))",
            b"(x y:)",
            b"x (root)",
            b"(x)(y)",
            b"(MISSING word)",
            b"(root) !",
            b"(root (wrong))",
        ):
            raw = b"input\n---\n" + expr
            with self.assertRaises(ValueError):
                gf.diagnostic_input(raw, gf.boundary(raw), lambda _: b"(root (word))")
        raw = b"input\n---\n(root)"
        with self.assertRaises(ValueError):
            gf.diagnostic_input(raw, gf.Boundary(2, 6, 10), lambda _: b"(root)")

    def test_descendants(self):
        reg = Mock()
        reg.rows.return_value = [
            item(b"word hello\n---\n(root (word))"),
            item(b"word", True),
            item(b"hello", True),
            item(b"(root", True),
            item(b"---", True),
            item(b"hello\n---\n(root", True),
            item(b"(root", True, "g2"),
            item(b"plain", group="g3"),
        ]
        rows = gf.audit(reg, "develop", sources={"example"})
        self.assertEqual(
            [x[2] for x in rows],
            [
                "combined",
                "ambiguous",
                "input",
                "answer",
                "boundary",
                "boundary",
                "unresolved",
                "source",
            ],
        )

    def test_source_binding(self):
        reg = Mock()
        for purpose in (
            "validate",
            "cross_application",
            "fit",
            "calibrate",
            "sealed_final",
        ):
            with self.assertRaises(PermissionError):
                list(gf.audit(reg, purpose, sources={"example"}))
        reg.rows.assert_not_called()
        i, d, b = item(b"test")
        reg.rows.return_value = [(i, d, b)]
        with self.assertRaises(ValueError):
            list(gf.audit(reg, "diagnose", sources={"example"}))
        reg.rows.return_value = [(i, d, b + b"!")]
        with self.assertRaises(ValueError):
            list(gf.audit(reg, "develop", sources={"example"}))
        self.assertEqual(list(gf.audit(reg, "develop", sources={"other"})), [])
