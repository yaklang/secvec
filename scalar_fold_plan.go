package secvec

import (
	"cmp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/yaklang/minirehs/ragel"
	"golang.org/x/text/unicode/norm"
)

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
		if isASCIIAlphaByte(c) {
			set |= alpha
		}
		if jsonDigit(c) {
			set |= digit
		}
		if sqlNameByte(c) {
			set |= name
		}
		if c == '\'' || c == '"' {
			set |= quote
		}
		classes[i] = set
	}
	common := ragel.FoldSpec{Limit: maxNumericView, Classes: classes}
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

// SymbolMap stores one page per occupied Unicode block. Declare ranges
// directly so construction need not enumerate unmapped code points.
func scalarFoldSymbols(plain *ragel.FoldSpec) *ragel.SymbolMap {
	const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	ranges := []ragel.SymbolRange{
		// U+0085 is Unicode whitespace even without adjacent name bytes.
		{First: 0x80, Last: 0x84, Class: syntaxControl},
		{First: 0x86, Last: 0x9f, Class: syntaxControl},
		{First: 0x180e, Last: 0x180e, Class: syntaxControl},
		{First: 0x300, Last: 0x36f, Class: syntaxAccent},
		{First: 0xad, Last: 0xad, Class: syntaxJoin},
		{First: 0x200b, Last: 0x200f, Class: syntaxJoin},
		{First: 0x202a, Last: 0x202e, Class: syntaxJoin},
		{First: 0x2060, Last: 0x2069, Class: syntaxJoin},
		{First: 0xfe0f, Last: 0xfe0f, Class: syntaxJoin},
		{First: 0xfeff, Last: 0xfeff, Class: syntaxJoin},
		{First: 0xe0001, Last: 0xe0001, Class: syntaxJoin},
		{First: 0x1d400, Last: 0x1d6a3, Bytes: letters},
		{First: 0x1d7ce, Last: 0x1d7ff, Bytes: "0123456789"},
	}
	add := func(r rune, b string) { ranges = append(ranges, ragel.SymbolRange{First: r, Last: r, Bytes: b}) }
	for _, entry := range [...]struct{ glyphs, ascii string }{
		{"ΑαАа", "a"}, {"Сс", "c"}, {"ΕЕе", "e"}, {"ΙιІіİı", "i"}, {"K", "k"},
		{"ΜМ", "m"}, {"Ν", "n"}, {"ΟОοо", "o"}, {"ΡРр", "p"}, {"Ѕѕſ", "s"},
		{"ΤТ", "t"}, {"ΧХх", "x"}, {"⁄∕", "/"}, {"。｡․", "."},
	} {
		for _, r := range entry.glyphs {
			add(r, entry.ascii)
		}
	}
	// IsSpace uses the Unicode White_Space property above ASCII.
	for _, s := range unicode.White_Space.R16 {
		for r := rune(s.Lo); r <= rune(s.Hi); r += rune(s.Stride) {
			if r >= utf8.RuneSelf {
				add(r, " ")
			}
		}
	}
	for _, s := range unicode.White_Space.R32 {
		for r := rune(s.Lo); r <= rune(s.Hi); r += rune(s.Stride) {
			add(r, " ")
		}
	}
	var wide [0x7f - 0x21]byte
	for i := range wide {
		wide[i] = byte(0x21 + i)
	}
	ranges = append(ranges, ragel.SymbolRange{First: 0xff01, Last: 0xff5e, Bytes: string(wide[:])})
	for r := rune(0xfe50); r <= 0xfe6b; r++ {
		d := norm.NFKC.PropertiesString(string(r)).Decomposition()
		if len(d) == 1 && d[0] > ' ' && d[0] < 0x7f {
			add(r, string(d))
		}
	}
	for r := rune(0xfb00); r <= 0xfb06; r++ {
		d := norm.NFKC.PropertiesString(string(r)).Decomposition()
		ok := len(d) >= 2 && len(d) <= utf8.RuneLen(r)
		for _, c := range d {
			ok = ok && isASCIIAlphaByte(c)
		}
		if ok {
			class := syntaxLigature + byte(r-0xfb00)
			ranges = append(ranges, ragel.SymbolRange{First: r, Last: r, Class: class})
			plain.Rules = append(plain.Rules, ragel.FoldRule{Class: class, Output: string(d)})
		}
	}
	slices.SortFunc(ranges, func(a, b ragel.SymbolRange) int { return cmp.Compare(a.First, b.First) })
	reject := ragel.SymbolValue{Class: syntaxUnmapped}
	m, err := ragel.CompileSymbolMap(reject, reject, ranges)
	if err != nil {
		panic(err)
	}
	return m
}
