package secvec_tests

import (
	"math"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

func sameCoordinates(t *testing.T, cut int, got, want *projector.Projection) {
	t.Helper()
	if got.Status != want.Status {
		t.Fatalf("cut %d view %d: status %v, want %v", cut, got.View, got.Status, want.Status)
	}
	for i := range want.Vector {
		if got.Has(i) != want.Has(i) || want.Has(i) && got.Vector[i] != want.Vector[i] {
			t.Fatalf("cut %d view %d: dim %d = %g known=%t, want %g known=%t",
				cut, got.View, i, got.Vector[i], got.Has(i), want.Vector[i], want.Has(i))
		}
	}
}

func TestProjectionAtAllCuts(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		view       ragel.GrammarView
	}{
		{"percent", "r%28s%29", ragel.PercentView},
		{"json", "r\\u0028s\\u0029", ragel.JSONView},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const start = 51
			end := start + len(tc.text)
			var s ragel.GrammarStream
			s.Reset(vecplan.View(tc.view), nil)
			f := commitProjectorField(t, &s, 9, start, tc.text)
			raw := project(t, f, ragel.RawView, 9, start, end)
			decoded := project(t, f, tc.view, 9, start, end)
			wantDim(t, &raw, bracketNesting, 0)
			wantDim(t, &decoded, bracketNesting, .14) // r(s)
			wantDim(t, &decoded, symbolDensity, .5)
			for cut := 0; cut <= len(tc.text); cut++ {
				s.Reset(vecplan.View(tc.view), nil)
				f := commitProjectorField(t, &s, 9, start, tc.text[:cut], "", tc.text[cut:])
				a := project(t, f, ragel.RawView, 9, start, end)
				b := project(t, f, tc.view, 9, start, end)
				sameCoordinates(t, cut, &a, &raw)
				sameCoordinates(t, cut, &b, &decoded)
			}
		})
	}
}

func TestDelayedProjectionAcrossFields(t *testing.T) {
	var s ragel.GrammarStream
	s.Reset(vecplan.View(ragel.PercentView), nil)
	first := commitProjectorField(t, &s, 21, 40, "a%28b%29")
	second := commitProjectorField(t, &s, 22, 49, "33")
	// The producer may have been reused before either snapshot is projected.
	s.Reset(vecplan.AnyText(), nil)
	third := commitProjectorField(t, &s, 23, 0, "note")
	b := project(t, second, ragel.PercentView, 22, 49, 51)
	wantDim(t, &b, numericPurity, 1)
	wantDim(t, &b, bracketNesting, 0)
	wantDim(t, &b, entropy, 0)
	a := project(t, first, ragel.PercentView, 21, 40, 48)
	wantDim(t, &a, bracketNesting, .14)
	wantDim(t, &a, entropy, 2.0/8)
	c := project(t, third, ragel.RawView, 23, 0, 4)
	wantDim(t, &c, alphaPurity, 1)
	wantDim(t, &c, numericPurity, 0)
}

func TestLocalSyntaxFailurePreservesByteFacts(t *testing.T) {
	// A failed local production is not a decoder failure. The selected
	// spelling was fully observed and is still usable for byte statistics.
	f := vecplan.Payload([]byte("box("))
	p := project(t, f, ragel.RawView, f.Role, 0, 4)
	if p.Status&ragel.Invalid == 0 {
		t.Errorf("unfinished local group lost its invalid status: %v", p.Status)
	}
	wantDim(t, &p, lengthLog, math.Log(5)/math.Log(4097))
	wantDim(t, &p, symbolDensity, .25)
}

func TestProjectNoAllocations(t *testing.T) {
	var s ragel.GrammarStream
	s.Reset(vecplan.View(ragel.PercentView), nil)
	f := commitProjectorField(t, &s, 8, 19, "r%28s%29")
	for _, view := range []ragel.GrammarView{ragel.RawView, ragel.PercentView} {
		// Measure Project alone. Construct facts and read the result outside
		// the measured closure, without allocating an interface for the sink.
		var p projector.Projection
		var ok bool
		n := testing.AllocsPerRun(100, func() {
			p, ok = projector.Project(f, view)
		})
		if !ok || p.View != view || !p.Has(lengthLog) {
			t.Fatalf("view %d did not produce its length coordinate", view)
		}
		if n != 0 {
			t.Errorf("view %d: Project allocated %g times per call, want zero", view, n)
		}
	}
}
