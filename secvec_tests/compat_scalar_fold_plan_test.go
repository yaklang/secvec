package secvec_tests

import (
	"bytes"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

func TestScalarFoldPlainAndGuarded(t *testing.T) {
	// Empty expectations mean the view must not be promoted. A rejected
	// spelling can still leave a partial prefix in the private destination.
	for i, tt := range []struct{ src, plain, guarded string }{
		{"Notebook 42", "", ""},
		{"ＡｂＣ", "AbC", ""},
		{"\U0001d400\U0001d41b", "Ab", ""},
		{"\U0001d400\U0001d41b\U0001d7d3", "Ab5", "Ab5"},
		{"ΑаΙıK", "aaiik", ""},
		{"Letters。2024", "Letters.2024", "Letters.2024"},
		{"ﬁle ﬂower ﬃ", "file flower ffi", ""},
		{"中文说明 ＡＢＣ", "", ""},
		{"Café notes", "", ""},
		{"A\u0301B", "AB", ""},
		{"A\u0301", "A", ""},
		{"\u0301A", "", ""},
		{"b\u0301y", "by", "by"},
		{"b\u0301ｙ", "by", ""},
		{"ＢY", "BY", "BY"},
		{"ＢYtes", "BYtes", ""},
		{"By\u200dBook", "ByBook", "By Book"},
		{"d\u200d'Art", "d'Art", "d'Art"},
		{"A\u00ad8", "A8", "A 8"},
		{"A\u0080B", "", "A B"},
		{"A\u0085B", "A B", "A B"},
		{"x\ry", "x y", ""},
		{"x\r\n", "", ""},
		{"x\r", "", ""},
		{" \t\u3000\v\f", " \t \v\f", " \t \v\f"},
		{"a\x00Ａ", "a\x00A", ""},
		{"Ａ\xff", "", ""},
		{"Ａ\xef\xbc", "", ""},
		{"Ａ\ufffd", "", ""},
	} {
		src := []byte(tt.src)
		for _, sql := range []bool{false, true} {
			var dst [vecplan.MaxNumericView]byte
			n := vecplan.FoldSyntax(src, &dst, sql, nil)
			want := tt.plain
			if sql {
				want = tt.guarded
			}
			if string(dst[:n]) != want || string(src) != tt.src {
				t.Fatalf("case %d mode %t: length %d, want %d", i, sql, n, len(want))
			}
		}
	}
}

func TestScalarFoldOptionalProjection(t *testing.T) {
	d, err := ragel.CompileASCIIClassifier([]string{"(?i:afield)"}, 32)
	if err != nil {
		t.Fatal(err)
	}
	w, err := ragel.CompileLexemePlan("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", d)
	if err != nil {
		t.Fatal(err)
	}
	var got ragel.FoldToken
	var count int
	view := ragel.FoldProjection{Base: 100, Lexemes: w, Token: func(x ragel.FoldToken) { got = x; count++ }}
	var dst [vecplan.MaxNumericView]byte
	src := []byte(" \tＡ\u200bﬁeld \r\n")
	n := vecplan.FoldSyntax(src, &dst, false, &view)
	if n != 11 || count != 1 || string(dst[view.Trim.Start:view.Trim.End]) != "Afield" ||
		got.GrammarSpan != view.Trim || got.RawStart != 102 || got.RawEnd != 114 ||
		!got.Changed || got.Facts.Match.Classes() != 1 ||
		view.LowerTrimMask != expectedFoldedOctets(bytes.TrimSpace(dst[:n])) {
		t.Fatalf("unexpected projected word, trim or source: n=%d count=%d span=%+v", n, count, view.Trim)
	}
	if n := vecplan.FoldSyntax([]byte("plain"), &dst, false, &view); n != 0 {
		t.Fatal("unchanged view promoted")
	}
}

func TestScalarFoldBoundAndAllocation(t *testing.T) {
	src := []byte(strings.Repeat("a", vecplan.MaxNumericView-3) + "Ａ")
	var b [vecplan.MaxNumericView]byte
	if n := vecplan.FoldSyntax(src, &b, false, nil); n != vecplan.MaxNumericView-2 || b[n-1] != 'A' {
		t.Fatal("exact budget rejected")
	}
	if n := vecplan.FoldSyntax(append(src, 'a'), &b, false, nil); n != 0 {
		t.Fatal("input beyond budget accepted")
	}
	view := []byte("By\u200dBook")
	if n := testing.AllocsPerRun(10, func() {
		var dst [vecplan.MaxNumericView]byte
		if vecplan.FoldSyntax(src, &dst, false, nil) == 0 || vecplan.FoldSyntax(view, &dst, true, nil) == 0 {
			t.Fatal("missing changed view")
		}
	}); n != 0 {
		t.Fatalf("steady-state allocations: %v", n)
	}
}

// An folded ASCII mask over the expected spelling, outside the parser.
func expectedFoldedOctets(text []byte) (bits [4]uint64) {
	for _, c := range text {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		bits[c>>6] |= 1 << (c & 63)
	}
	return bits
}
