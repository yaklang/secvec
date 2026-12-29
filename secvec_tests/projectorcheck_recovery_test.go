package secvec_tests

import (
	"math"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

// Into reuses a caller-owned destination. Check it against the public
// value-returning entry point, including failure after a populated result.
func reuseProjection(t *testing.T, dst *projector.Projection, f ragel.FieldFacts, v ragel.GrammarView, valid bool) {
	t.Helper()
	p, ok := projector.Project(f, v)
	written := projector.Into(&f, v, dst)
	if ok != valid || written != valid {
		t.Fatalf("view %d Project=%t Into=%t, want %t; raw bytes=%d span=%d status=%v transform=%v, derived bytes=%d status=%v transform=%v", v, ok, written, valid,
			f.Raw.Bytes, f.RawEnd-f.RawStart, f.Raw.Status, f.Raw.Transform, f.Derived.Bytes, f.Derived.Status, f.Derived.Transform)
	}
	if !valid {
		for i := range p.Vector {
			if p.Has(i) || dst.Has(i) || p.Vector[i] != 0 || dst.Vector[i] != 0 {
				t.Fatalf("rejected view %d retained a measurement at d[%d]", v, i)
			}
		}
		return
	}
	status := f.Raw.Status
	if v != ragel.RawView {
		status = f.Derived.Status
	}
	if p.View != v || p.Role != f.Role || p.RawStart != f.RawStart || p.RawEnd != f.RawEnd || p.Status != status {
		t.Fatalf("view %d: lost field identity or selected status %v, got role=%d [%d,%d) view=%d status=%v",
			v, status, p.Role, p.RawStart, p.RawEnd, p.View, p.Status)
	}
	equalProjection(t, dst, &p)
}

func TestRecoveryDoesNotJoinFields(t *testing.T) {
	for _, tc := range []struct {
		name, broken string
		view         ragel.GrammarView
	}{
		{"percent", "note%", ragel.PercentView},
		{"form", "note%4", ragel.FormView},
		{"json", "note\\u00", ragel.JSONView},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s, fresh ragel.GrammarStream
			var dst projector.Projection
			plan := vecplan.View(tc.view)
			s.Reset(plan, nil)
			fresh.Reset(plan, nil)
			broken := partition(t, &s, 17, 7, tc.broken, 0)
			if broken.Derived.Transform&(ragel.Invalid|ragel.Recovered) != ragel.Invalid|ragel.Recovered {
				t.Fatalf("expected local decoder recovery, got %v", broken.Derived.Transform)
			}
			reuseProjection(t, &dst, broken, ragel.RawView, true)
			wantDim(t, &dst, lengthLog, math.Log1p(float64(len(tc.broken)))/math.Log(4097))
			reuseProjection(t, &dst, broken, tc.view, false)

			// These digits would complete the previous escape if state leaked.
			next := partition(t, &s, 18, 28, "41", 0)
			clean := commitProjectorField(t, &fresh, 18, 28, "41")
			for _, v := range []ragel.GrammarView{tc.view, ragel.RawView} {
				reuseProjection(t, &dst, next, v, true)
				want := project(t, clean, v, 18, 28, 30)
				equalProjection(t, &dst, &want)
				wantDim(t, &dst, numericPurity, 1)
				wantDim(t, &dst, entropy, 1.0/8)
			}
			reuseProjection(t, &dst, vecplan.Payload(nil), ragel.RawView, false)
		})
	}
}

func TestMessageDerivedBudget(t *testing.T) {
	base, err := vecplan.Compile(ragel.GrammarLimits{DerivedBytes: 64})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := base.WithView(ragel.PercentView)
	if err != nil {
		t.Fatal(err)
	}
	var s ragel.GrammarStream
	var dst projector.Projection
	s.Reset(plan, nil)
	// The first field is 65 raw bytes and 63 decoded bytes. The next
	// escape uses exactly the final decoded byte in the message budget.
	first := partition(t, &s, 10, 3, strings.Repeat("m", 62)+"%71", 73)
	last := partition(t, &s, 11, 69, "%72", 0)
	if first.Derived.Bytes != 63 || last.Derived.Bytes != 1 || s.Stats().DerivedBytes != 64 {
		t.Fatalf("budget charged %d + %d, total %d", first.Derived.Bytes, last.Derived.Bytes, s.Stats().DerivedBytes)
	}
	reuseProjection(t, &dst, first, ragel.PercentView, true)
	checkSurface(t, &dst, strings.Repeat("m", 62)+"q", 0, 0, 0)
	reuseProjection(t, &dst, last, ragel.PercentView, true)
	checkSurface(t, &dst, "r", 0, 0, 0)

	over := commitProjectorField(t, &s, 12, 73, "s")
	if over.Derived.Transform&(ragel.Overflow|ragel.Truncated) != ragel.Overflow|ragel.Truncated || s.Stats().DerivedBytes != 64 {
		t.Fatalf("excess byte silently accepted: transform=%v total=%d", over.Derived.Transform, s.Stats().DerivedBytes)
	}
	reuseProjection(t, &dst, over, ragel.PercentView, false)
	reuseProjection(t, &dst, over, ragel.RawView, true)
	saved := dst
	s.Reset(plan, nil)
	retry := commitProjectorField(t, &s, 12, 73, "s")
	reuseProjection(t, &dst, retry, ragel.RawView, true)
	equalProjection(t, &dst, &saved)
	reuseProjection(t, &dst, retry, ragel.PercentView, true)
	checkSurface(t, &dst, "s", 0, 0, 0)
	reuseProjection(t, &dst, over, ragel.PercentView, false)
}

func TestLocalBudgetKeepsByteMeasurements(t *testing.T) {
	for _, tc := range []struct {
		name   string
		limits ragel.GrammarLimits
	}{
		{"depth", ragel.GrammarLimits{Depth: 2}},
		{"events", ragel.GrammarLimits{Events: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan, err := vecplan.Compile(tc.limits)
			if err != nil {
				t.Fatal(err)
			}
			var s ragel.GrammarStream
			var dst projector.Projection
			s.Reset(plan, func(ragel.GrammarEvent) {})
			const text = "a(b(c(x)))"
			f := partition(t, &s, 14, 23, text, 0)
			if f.Raw.Status&ragel.Overflow == 0 {
				t.Fatal("local budget not exercised")
			}
			t.Run("measurements", func(t *testing.T) {
				if f.Raw.Bytes != len(text) || f.Raw.Transform != 0 {
					t.Fatalf("spelling itself was incomplete: bytes=%d transform=%v", f.Raw.Bytes, f.Raw.Transform)
				}
				reuseProjection(t, &dst, f, ragel.RawView, true)
				wantDim(t, &dst, lengthLog, math.Log1p(float64(len(text)))/math.Log(4097))
				wantDim(t, &dst, symbolDensity, 6.0/float64(len(text)))
			})
			t.Run("reset", func(t *testing.T) {
				s.Reset(plan, nil)
				clean := commitProjectorField(t, &s, 1, 0, "oak")
				reuseProjection(t, &dst, clean, ragel.RawView, true)
				want := project(t, vecplan.Payload([]byte("oak")), ragel.RawView, 1, 0, 3)
				equalProjection(t, &dst, &want)
			})
		})
	}
}
