package secvec_tests

import (
	"math"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

// Pin the public PVec2x coordinates from dims.go and docs/DIMENSIONS.md.
// This suite links only the new producer and projector, never the old engine.
const (
	numericPurity  = 0
	alphaPurity    = 1
	lengthLog      = 8
	entropy        = 9
	symbolRichness = 11
	symbolDensity  = 12
	bracketNesting = 19
	httpMethodRisk = 91
	responseStatus = 106
)

func wantDim(t *testing.T, p *projector.Projection, i int, want float64) {
	t.Helper()
	if !p.Has(i) {
		t.Errorf("view %d: dimension %d unknown, want known %g", p.View, i, want)
		return
	}
	got := float64(p.Vector[i])
	if math.IsNaN(got) || math.Abs(got-want) > 1e-6 {
		t.Errorf("view %d: dimension %d = %g, want %g", p.View, i, got, want)
	}
}

func TestPayloadScalar(t *testing.T) {
	// Two equally frequent digits carry one bit of entropy per byte.
	f := vecplan.Payload([]byte("1122"))
	p, ok := projector.Project(f, ragel.RawView)
	if !ok {
		t.Fatal("complete raw decimal was not projectable")
	}
	if p.Role != f.Role || p.View != ragel.RawView || p.RawStart != 0 || p.RawEnd != 4 || p.Status != 0 {
		t.Fatalf("role=%d view=%d span=[%d,%d) status=%v", p.Role, p.View, p.RawStart, p.RawEnd, p.Status)
	}
	wantDim(t, &p, numericPurity, 1)
	wantDim(t, &p, alphaPurity, 0)
	wantDim(t, &p, lengthLog, math.Log(5)/math.Log(4097))
	wantDim(t, &p, entropy, 1.0/8)
	wantDim(t, &p, symbolDensity, 0)
	for _, i := range []int{httpMethodRisk, responseStatus} {
		if p.Has(i) {
			t.Errorf("field without HTTP context claimed dimension %d", i)
		}
	}
}

func project(t *testing.T, f ragel.FieldFacts, view ragel.GrammarView, role ragel.Role, start, end int) projector.Projection {
	t.Helper()
	p, ok := projector.Project(f, view)
	if !ok {
		t.Fatalf("missing projection for view %d role %d span [%d,%d)", view, role, start, end)
	}
	if p.View != view || p.Role != role || p.RawStart != start || p.RawEnd != end {
		t.Fatalf("got view %d role %d span [%d,%d), want view %d role %d span [%d,%d)",
			p.View, p.Role, p.RawStart, p.RawEnd, view, role, start, end)
	}
	return p
}

func TestSameAlphabetDifferentDistribution(t *testing.T) {
	// Both inputs have the same length and byte set. Presence bits alone
	// cannot distinguish a uniform distribution from a 3:1 distribution.
	for _, tc := range []struct {
		text string
		bits float64
	}{
		{"aabb", 1},
		{"aaab", 2 - .75*math.Log2(3)},
	} {
		t.Run(tc.text, func(t *testing.T) {
			f := vecplan.Payload([]byte(tc.text))
			p := project(t, f, ragel.RawView, f.Role, 0, 4)
			wantDim(t, &p, numericPurity, 0)
			wantDim(t, &p, alphaPurity, 1)
			wantDim(t, &p, entropy, tc.bits/8)
		})
	}
}

func TestStructureRequiresNestingNotGroupCount(t *testing.T) {
	// Same histogram, two complete calls apiece. The production PVec2x
	// projection in projection_statistics.go weighs each level by .14.
	for _, tc := range []struct {
		text  string
		depth int
	}{
		{"a(b)+c(d)", 1},
		{"a(b+c(d))", 2},
	} {
		t.Run(tc.text, func(t *testing.T) {
			f := vecplan.Payload([]byte(tc.text))
			p := project(t, f, ragel.RawView, f.Role, 0, 9)
			wantDim(t, &p, bracketNesting, .14*float64(tc.depth))
			wantDim(t, &p, symbolRichness, 3.0/9)
			wantDim(t, &p, symbolDensity, 5.0/9)
			wantDim(t, &p, lengthLog, math.Log(10)/math.Log(4097))
		})
	}
}

func TestEmptyMaskHasNoMeasurements(t *testing.T) {
	// A zeroed workspace has no facts in either half of the mask.
	// Contrast with the measured zeroes in TestPayloadScalar.
	var p projector.Projection
	if len(p.Vector) != 128 {
		t.Fatalf("PVec2x width = %d, want 128", len(p.Vector))
	}
	for i := range p.Vector {
		if p.Has(i) {
			t.Errorf("unpopulated projection claims dimension %d", i)
		}
	}
}
