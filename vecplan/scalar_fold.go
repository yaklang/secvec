package vecplan

import (
	"strings"

	"github.com/yaklang/minirehs/ragel"
)

// MaxNumericView bounds the spelling inspected by standalone scalar plans.
const MaxNumericView = 256

// PlainFold returns the shared folding table for consumers that also
// subscribe to a lexical stream. The compiled table is read-only.
func PlainFold() *ragel.FoldPlan { return scalarFoldPlan }

// FoldSyntax applies the compiled plan to a standalone spelling. It
// returns the committed length or zero for an unchanged, rejected or
// over-budget view. Partial scratch contents are never a match.
func FoldSyntax(p []byte, buf *[MaxNumericView]byte, sql bool, projection *ragel.FoldProjection) int {
	if len(p) > len(buf) {
		return 0
	}
	plan := scalarFoldPlan
	if sql {
		plan = sqlFoldPlan
	}
	r := plan.Apply(buf[:], p, projection)
	if r.Status != 0 || !r.Changed {
		return 0
	}
	if sql && !r.ChangedBreak && r.ChangedWords == 0 && r.Tags&syntaxQuoteGap == 0 {
		return 0
	}
	return r.Bytes
}

var alteredSyntaxWords = [...]string{"select", "union", "from", "where", "and", "or", "xor", "order", "by", "group", "limit", "offset", "set", "delete", "drop", "table", "database", "insert", "into", "values", "sleep", "waitfor", "case", "when", "then", "else", "end"}

func asciiLetter(c byte) bool { return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' }

func quoteASCIIRegexMeta(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 4)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\\', '.', '+', '*', '?', '(', ')', '|', '[', ']', '{', '}', '^', '$':
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	return b.String()
}

const (
	syntaxUnmapped byte = iota + 1
	syntaxCR
	syntaxControl
	syntaxJoin
	syntaxAccent
	syntaxLigature
)

const syntaxQuoteGap = 1

var scalarFoldPlan, sqlFoldPlan = compileScalarFolds()

// Compile the two policies over a shared spelling table. Compatibility
// decomposition is restricted to the same small glyph sets as before.
// It never runs on a request or changes the original field.
func compileScalarFolds() (*ragel.FoldPlan, *ragel.FoldPlan) {
	const (
		present uint32 = 1 << iota
		notLF
		printable
		alpha
		digit
		name
		quote
	)
	var classes [256]uint32
	for i := range classes {
		c := byte(i)
		set := present
		if c != '\n' {
			set |= notLF
		}
		if c >= ' ' && c < 0x7f {
			set |= printable
		}
		if asciiLetter(c) {
			set |= alpha
		}
		if c >= '0' && c <= '9' {
			set |= digit
		}
		if set&(alpha|digit) != 0 || c == '_' {
			set |= name
		}
		if c == '\'' || c == '"' {
			set |= quote
		}
		classes[i] = set
	}
	common := ragel.FoldSpec{Limit: MaxNumericView, Classes: classes}
	plain, sql := common, common
	plain.ASCII['\r'] = syntaxCR
	plain.Rules = []ragel.FoldRule{
		{Class: syntaxCR, Right: notLF, Output: " "},
		{Class: syntaxCR, Output: "\r"},
		{Class: syntaxAccent, Left: printable},
		{Class: syntaxJoin},
	}
	sql.Rules = []ragel.FoldRule{
		{Class: syntaxControl, Left: name, Right: name, Output: " "},
		{Class: syntaxAccent, Left: alpha, Right: alpha},
		{Class: syntaxJoin, Left: ragel.FoldEdge, Right: ragel.FoldEdge, Reject: true},
		{Class: syntaxJoin, Left: alpha, Right: digit, Output: " "},
		{Class: syntaxJoin, Left: digit, Right: alpha, Output: " "},
		{Class: syntaxJoin, Left: alpha, Right: alpha, After: 1, Output: " "},
		{Class: syntaxJoin, Left: quote, Right: present, Tags: syntaxQuoteGap},
		{Class: syntaxJoin, Left: present, Right: quote, Tags: syntaxQuoteGap},
		{Class: syntaxJoin},
	}
	terms := make([]string, len(alteredSyntaxWords))
	for i, s := range alteredSyntaxWords {
		terms[i] = quoteASCIIRegexMeta(s)
	}
	d, err := ragel.CompileASCIIClassifier([]string{"(?i:" + strings.Join(terms, "|") + ")"}, 512)
	if err != nil {
		panic(err)
	}
	sql.Words, err = ragel.CompileLexemePlan("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", d)
	if err != nil {
		panic(err)
	}
	symbols := scalarFoldSymbols(&plain)
	plain.Symbols, sql.Symbols = symbols, symbols
	a, err := ragel.CompileFoldPlan(plain)
	if err != nil {
		panic(err)
	}
	b, err := ragel.CompileFoldPlan(sql)
	if err != nil {
		panic(err)
	}
	return a, b
}

// Keep the finite compatibility alphabet in code point order. Only the
// declared punctuation and ligatures participate in compatibility folding.
// Ranges repeat their byte pattern. The two mathematical alphabets and
// full-width ASCII therefore need only one entry each.
func scalarFoldSymbols(plain *ragel.FoldSpec) *ragel.SymbolMap {
	const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	const printable = "!\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~"
	ranges := []ragel.SymbolRange{
		{First: 0x80, Last: 0x84, Class: syntaxControl},
		{First: 0x85, Last: 0x85, Bytes: " "},
		{First: 0x86, Last: 0x9f, Class: syntaxControl},
		{First: 0xa0, Last: 0xa0, Bytes: " "},
		{First: 0xad, Last: 0xad, Class: syntaxJoin},
		{First: 0x130, Last: 0x131, Bytes: "i"},
		{First: 0x17f, Last: 0x17f, Bytes: "s"},
		{First: 0x300, Last: 0x36f, Class: syntaxAccent},
		{First: 0x391, Last: 0x391, Bytes: "a"},
		{First: 0x395, Last: 0x395, Bytes: "e"},
		{First: 0x399, Last: 0x399, Bytes: "i"},
		{First: 0x39c, Last: 0x39d, Bytes: "mn"},
		{First: 0x39f, Last: 0x39f, Bytes: "o"},
		{First: 0x3a1, Last: 0x3a1, Bytes: "p"},
		{First: 0x3a4, Last: 0x3a4, Bytes: "t"},
		{First: 0x3a7, Last: 0x3a7, Bytes: "x"},
		{First: 0x3b1, Last: 0x3b1, Bytes: "a"},
		{First: 0x3b9, Last: 0x3b9, Bytes: "i"},
		{First: 0x3bf, Last: 0x3bf, Bytes: "o"},
		{First: 0x405, Last: 0x406, Bytes: "si"},
		{First: 0x410, Last: 0x410, Bytes: "a"},
		{First: 0x415, Last: 0x415, Bytes: "e"},
		{First: 0x41c, Last: 0x41c, Bytes: "m"},
		{First: 0x41e, Last: 0x41e, Bytes: "o"},
		{First: 0x420, Last: 0x422, Bytes: "pct"},
		{First: 0x425, Last: 0x425, Bytes: "x"},
		{First: 0x430, Last: 0x430, Bytes: "a"},
		{First: 0x435, Last: 0x435, Bytes: "e"},
		{First: 0x43e, Last: 0x43e, Bytes: "o"},
		{First: 0x440, Last: 0x441, Bytes: "pc"},
		{First: 0x445, Last: 0x445, Bytes: "x"},
		{First: 0x455, Last: 0x456, Bytes: "si"},
		{First: 0x1680, Last: 0x1680, Bytes: " "},
		{First: 0x180e, Last: 0x180e, Class: syntaxControl},
		{First: 0x2000, Last: 0x200a, Bytes: " "},
		{First: 0x200b, Last: 0x200f, Class: syntaxJoin},
		{First: 0x2024, Last: 0x2024, Bytes: "."},
		{First: 0x2028, Last: 0x2029, Bytes: " "},
		{First: 0x202a, Last: 0x202e, Class: syntaxJoin},
		{First: 0x202f, Last: 0x202f, Bytes: " "},
		{First: 0x2044, Last: 0x2044, Bytes: "/"},
		{First: 0x205f, Last: 0x205f, Bytes: " "},
		{First: 0x2060, Last: 0x2069, Class: syntaxJoin},
		{First: 0x212a, Last: 0x212a, Bytes: "k"},
		{First: 0x2215, Last: 0x2215, Bytes: "/"},
		{First: 0x3000, Last: 0x3000, Bytes: " "},
		{First: 0x3002, Last: 0x3002, Bytes: "."},
		{First: 0xfb00, Last: 0xfb00, Class: syntaxLigature + 0},
		{First: 0xfb01, Last: 0xfb01, Class: syntaxLigature + 1},
		{First: 0xfb02, Last: 0xfb02, Class: syntaxLigature + 2},
		{First: 0xfb03, Last: 0xfb03, Class: syntaxLigature + 3},
		{First: 0xfb04, Last: 0xfb04, Class: syntaxLigature + 4},
		{First: 0xfb05, Last: 0xfb05, Class: syntaxLigature + 5},
		{First: 0xfb06, Last: 0xfb06, Class: syntaxLigature + 6},
		{First: 0xfe0f, Last: 0xfe0f, Class: syntaxJoin},
		{First: 0xfe50, Last: 0xfe50, Bytes: ","},
		{First: 0xfe52, Last: 0xfe52, Bytes: "."},
		{First: 0xfe54, Last: 0xfe57, Bytes: ";:?!"},
		{First: 0xfe59, Last: 0xfe5c, Bytes: "(){}"},
		{First: 0xfe5f, Last: 0xfe66, Bytes: "#&*+-<>="},
		{First: 0xfe68, Last: 0xfe6b, Bytes: "\\$%@"},
		{First: 0xfeff, Last: 0xfeff, Class: syntaxJoin},
		{First: 0xff01, Last: 0xff5e, Bytes: printable},
		{First: 0xff61, Last: 0xff61, Bytes: "."},
		{First: 0x1d400, Last: 0x1d6a3, Bytes: letters},
		{First: 0x1d7ce, Last: 0x1d7ff, Bytes: "0123456789"},
		{First: 0xe0001, Last: 0xe0001, Class: syntaxJoin},
	}
	for i, text := range [...]string{"ff", "fi", "fl", "ffi", "ffl", "st", "st"} {
		plain.Rules = append(plain.Rules, ragel.FoldRule{Class: syntaxLigature + byte(i), Output: text})
	}
	reject := ragel.SymbolValue{Class: syntaxUnmapped}
	m, err := ragel.CompileSymbolMap(reject, reject, ranges)
	if err != nil {
		panic(err)
	}
	return m
}
