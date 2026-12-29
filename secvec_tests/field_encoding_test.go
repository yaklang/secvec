//go:build minirehs_regions

package secvec_tests

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
	"reflect"
	"strings"
	"testing"
)

func TestFieldEncodingOperatorContext(t *testing.T) {
	for _, tc := range []struct {
		input                     string
		units, rawNum, derivedNum int
		raw                       int64
		malformed                 bool
	}{
		{"%20%20%2012*3", 3, 2, 2, 36, false},
		{"%41%42%43", 3, 0, 0, 0, false},
		{"%2a%20%20", 3, 0, 0, 0, false},
		{"23%20", 0, 2, 1, 3, false},
		{"(22+1)%20", 0, 3, 2, 3, false},
		{"%7", 0, 1, 1, 0, true},
		{"%7?3", 0, 2, 2, 0, true},
		{"%--%2010", 1, 1, 1, 0, true},
	} {
		t.Run(tc.input, func(t *testing.T) {
			p := vecplan.View(ragel.PercentView)
			a := observe(t, p, tc.input, ragel.TreeOutput, true)
			b := observe(t, p, tc.input, ragel.TreeOutput, false)
			if !reflect.DeepEqual(a, b) {
				t.Fatal("chunk boundary changed tokens")
			}
			raw, derived := a.facts.Raw, a.facts.Derived
			if raw.Expr.Numbers != tc.rawNum || derived.Expr.Numbers != tc.derivedNum || (derived.Transform&ragel.Invalid != 0) != tc.malformed || tc.raw != 0 && raw.Expr.Last != (ragel.Constant{Numerator: tc.raw, Denominator: 1}) {
				t.Fatalf("numbers=%d/%d last=%v transform=%v", raw.Expr.Numbers, derived.Expr.Numbers, raw.Expr.Last, derived.Transform)
			}
			units := 0
			for _, e := range a.events {
				if e.Kind == ragel.GrammarEncodedUnit {
					units++
					if e.View != ragel.RawView || e.End-e.Start != 3 || e.RawStart != base+e.Start || e.RawEnd != base+e.End || tc.input[e.Start] != '%' {
						t.Fatal(e)
					}
				}
			}
			if units != tc.units {
				t.Fatal(units, tc.units)
			}
		})
	}
}
func TestFieldEncodingEvidenceLimit(t *testing.T) {
	p, e := vecplan.Compile(ragel.GrammarLimits{Events: 3})
	if e != nil {
		t.Fatal(e)
	}
	p, e = p.WithView(ragel.PercentView)
	if e != nil {
		t.Fatal(e)
	}
	text := strings.Repeat("%20", 18) + "(4-1)*5"
	a := observe(t, p, text, ragel.SummaryOutput, false)
	b := observe(t, p, text, ragel.EvidenceOutput, true)
	if a.facts.Derived.Expr != b.facts.Derived.Expr || b.facts.Derived.Expr.Last != (ragel.Constant{Numerator: 15, Denominator: 1}) || b.stats.Events != 3 || b.stats.Dropped == 0 || b.facts.Status&ragel.Overflow == 0 {
		t.Fatal("delivery altered computation", a.facts.Derived.Expr, b.facts.Derived.Expr, b.stats)
	}
}
