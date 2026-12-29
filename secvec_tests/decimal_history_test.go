package secvec_tests

import (
	"math/big"
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// Migrate the finite numbers in morpheme/decimal_test.go at ad30494.
// Compare the *exact value*, not the previous formatter's private key.
// The committed expression is an assignment, so its Last is observable
// even when the number itself contains no operator.
func TestFeatureDecimalIdentityBySplit(t *testing.T) {
	for _, src := range []string{
		"0.0", "-0.000e+81", "0e-99", "-0", "90.000", "-9.00e+01", "-0.012",
		"0.1000", "10e-2", "1000E-3", "75.9E+0002", "9007199254740993.0",
		"9007199254740992.0", "0.000000000001", "0.0000000000001",
	} {
		t.Run(src, func(t *testing.T) {
			want, ok := new(big.Rat).SetString(src)
			if !ok || !want.Num().IsInt64() || !want.Denom().IsInt64() {
				t.Fatal("invalid test oracle")
			}
			text := "price=" + src
			x := observe(t, vecplan.AnyText(), text, ragel.EvidenceOutput, false)
			v := x.facts.Raw.Expr
			if v.Numbers != 1 || v.Assignments != 1 || v.Last.Numerator != want.Num().Int64() || v.Last.Denominator != want.Denom().Int64() {
				t.Errorf("got %+v want %s", v, want.RatString())
			}
			for at := 0; at <= len(text); at++ {
				var s ragel.GrammarStream
				var log []ragel.GrammarEvent
				s.Reset(vecplan.AnyText(), func(e ragel.GrammarEvent) { log = append(log, e) })
				f := commit(t, &s, 1, base, text[:at], text[at:])
				if f != x.facts || s.Stats() != x.stats || !reflect.DeepEqual(log, x.events) {
					t.Fatalf("different constant or spans at split=%d", at)
				}
			}
		})
	}
}

func TestFeatureHistoricalDecimalRelations(t *testing.T) {
	// Reduction into a bounded rational can be unknown. Independently
	// observable true and false are never interchangeable with unknown.
	for _, tc := range []struct {
		expr             string
		yes, no, unknown int
	}{
		{"0.1 + 0.2 = 0.3", 1, 0, 0},
		{"(0.3 - 0.1) * 10 = 2", 1, 0, 0},
		{"1.20e1 / 5 = 2.4", 1, 0, 0},
		{"0.1e1 = 1", 1, 0, 0},
		{"9007199254740993 = 9007199254740992.0", 0, 1, 0},
		{"9007199254740993.0 > 9007199254740992", 1, 0, 0},
		{"0.1 + 0.2 < 0.299", 0, 1, 0},
		{"-0.0 = 0e-99", 1, 0, 0},
		{"1.2 / 0.0 = 1", 0, 0, 1},
		{"1.0 / 3 = 0.333333333333", 0, 1, 0},
		{"1.0000000000001 = 1", 0, 1, 0},
		{"1.0 + missing = 1", 0, 0, 1},
	} {
		t.Run(tc.expr, func(t *testing.T) {
			o := observe(t, vecplan.AnyText(), tc.expr, ragel.TreeOutput, true)
			x := o.facts.Raw.Expr
			if x.True != tc.yes || x.False != tc.no || x.Unknown != tc.unknown || x.Assignments != 0 || x.Last.Known() != (tc.unknown == 0) {
				t.Errorf("truth %+v want true=%d false=%d unknown=%d", x, tc.yes, tc.no, tc.unknown)
			}
			var cmp int
			for _, node := range o.events {
				if node.Kind != ragel.GrammarComparison {
					continue
				}
				cmp++
				if node.Value != x.Last || node.Left <= 0 || node.Right <= 0 || node.Left >= node.Node || node.Right >= node.Node || node.RawStart != base || node.RawEnd != base+len(tc.expr) {
					t.Errorf("invalid comparison tree %+v", node)
				}
			}
			if cmp != 1 {
				t.Errorf("comparisons=%d", cmp)
			}
		})
	}
}

// The old canonicalizer could keep an exponent outside int64. The
// current Constant cannot. Preserve the lexical number and do not invent
// a numeric value or silently underflow a nonzero input to zero.
func TestFeatureWideDecimalProvenance(t *testing.T) {
	for _, src := range []string{"1e32", "1.00e32", "1e-9999", "1e9999", "18446744073709551616e0", "1e10000"} {
		t.Run(src, func(t *testing.T) {
			o := observe(t, vecplan.AnyText(), src, ragel.TreeOutput, true)
			var seen int
			for _, n := range o.events {
				if n.Kind != ragel.GrammarNumber {
					continue
				}
				seen++
				if n.RawStart != base || n.RawEnd != base+len(src) || n.Value.Known() {
					t.Errorf("wide number %+v", n)
				}
			}
			if seen != 1 || o.facts.Raw.Expr.Numbers != 1 || o.facts.Raw.Expr.MaxWidth != len(src) {
				t.Errorf("seen=%d facts=%+v", seen, o.facts.Raw.Expr)
			}
		})
	}
}
