//go:build minirehs_regions

package secvec

import (
	"math/rand"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/vecplan"
)

func TestSparseFoldedWindowMatchesSeparateFacts(t *testing.T) {
	groups := fieldplan.SyntaxRoles()
	spec := ragel.DistributionSpec{RollupSpec: ragel.RollupSpec{MaxWidth: fieldplan.MaxScalarWidth, Window: 24}, Syntax: true, Groups: &groups}
	for i, role := range groups {
		spec.Symbols[i].Class = role + 1
	}
	plan, err := ragel.CompileDistribution(spec)
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewSource(42))
	for _, size := range []int{0, 1, 31, 32, 33, 63, 64, 65, 95, 96, 97, 255, 256, 511, 512} {
		data := make([]byte, size)
		for round := 0; round < 36; round++ {
			for i := range data {
				data[i] = byte(rng.Intn(256))
			}
			d := plan.Project(data)
			if d.OverLimit || d.Complete != (size != 0) || d.Width != size {
				t.Fatalf("n=%d incomplete window", size)
			}
			got, mask := d.Syntax, vecplan.FoldedMask(d.Alphabet)
			if want := httpScalarSyntaxWindow(data, true); got != want {
				t.Fatalf("n=%d round=%d window=%+v want %+v", size, round, got, want)
			}
			if mask != computeBytePresenceMask(data) {
				t.Fatalf("n=%d round=%d folded alphabet", size, round)
			}
		}
	}
}

func TestNeutralWindowOnlyFillsUnrankedCookieContext(t *testing.T) {
	const value = "ExampleBrowser/8.0 (Desktop; Device X) Client/2.1"
	win := httpScalarSyntaxWindow([]byte(value), true)
	want := windowFeatures(win)
	if want[1] == 0 || want[5] == 0 {
		t.Fatal("expected punctuation and spaces")
	}
	for _, tc := range []struct {
		name            string
		rank            float32
		sparse, windows bool
		skipped         int
		restore         bool
	}{
		{"missing", 0, true, true, 1, true},
		{"ranked", .01, true, true, 1, false},
		{"dense", 0, false, true, 1, false},
		{"off", 0, true, false, 1, false},
		{"none", 0, true, true, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &HTTPRegionWorkspace{sparseActive: tc.sparse, collectWindows: tc.windows, zeroSignalValues: tc.skipped}
			w.activeCookieValues = 1
			w.totals.first = tc.rank
			w.mergeNeutralWindow(win)
			w.mergeNeutralWindow(httpScalarSyntaxWindow([]byte("abc"), false))
			var v HTTPGlobalVector
			v[40] = .5
			v.finish(w, 2, 1)
			if v[40] != .5 {
				t.Fatalf("existing peak=%g", v[40])
			}
			for i := 1; i < 8; i++ {
				var expected float32
				if tc.restore {
					expected = want[i]
				}
				if v[40+i] != expected {
					t.Errorf("feature %d=%g want %g", 40+i, v[40+i], expected)
				}
			}
		})
	}
}

func TestNeutralHeaderCannotChangeActivePayload(t *testing.T) {
	win := httpScalarSyntaxWindow([]byte("Example (Device/1.0)"), true)
	for _, tc := range []struct{ active, cookies int }{{0, 0}, {1, 0}, {2, 1}, {3, 2}} {
		w := &HTTPRegionWorkspace{sparseActive: true, collectWindows: true, zeroSignalValues: 2, activeCookieValues: tc.cookies}
		w.mergeNeutralWindow(win)
		var g HTTPGlobalVector
		g[44] = .25
		g.finish(w, tc.active+2, 1)
		for i, v := range g[40:48] {
			want := float32(0)
			if i == 4 {
				want = .25
			}
			if v != want {
				t.Fatalf("active=%d cookies=%d feature=%d got %g want %g", tc.active, tc.cookies, 40+i, v, want)
			}
		}
	}
}

func TestSparseAdmittedValueWithoutRawSlot(t *testing.T) {
	// Exercise the production transition with no raw storage available.
	// An accidental reentry into scalarCandidates would index a nil slot.
	var w HTTPRegionWorkspace
	w.frame.batch.slots = make([]httpParamRef, 1)
	w.views.fields = make([]httpFieldMeta, 1)
	w.context.screen = true
	w.collectWindows = true
	c, ok := fieldplan.HTTPScalars().Windows.ProjectColumn(ragel.FlowContent, []byte("31415"))
	if !ok || !c.Distribution.Complete {
		t.Fatal("missing committed column")
	}
	detail, ok := w.sparseColumn(0, c)
	if !ok || detail.shape != DimNumericPurity+1 || detail.fit != 1 {
		t.Fatal("missing admitted scalar")
	}
	if !detail.decimal || detail.value[DimNumericPurity] != 1 {
		t.Fatal("lost admitted source facts")
	}
}
