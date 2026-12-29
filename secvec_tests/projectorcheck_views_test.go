package secvec_tests

import (
	"math"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

func commitProjectorField(t *testing.T, s *ragel.GrammarStream, role ragel.Role, start int, parts ...string) ragel.FieldFacts {
	t.Helper()
	if err := s.Begin(role, start); err != nil {
		t.Fatal(err)
	}
	for _, part := range parts {
		if err := s.Feed([]byte(part)); err != nil {
			t.Fatal(err)
		}
	}
	f, err := s.End()
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestSelectedSpelling(t *testing.T) {
	// Both spellings map to the same absolute source interval. The
	// histogram is local to the requested spelling, even after a fork.
	var s ragel.GrammarStream
	s.Reset(vecplan.View(ragel.PercentView), nil)
	f := commitProjectorField(t, &s, 17, 73, "1%", "3", "1")
	raw := project(t, f, ragel.RawView, 17, 73, 77)
	decoded := project(t, f, ragel.PercentView, 17, 73, 77)
	wantDim(t, &raw, entropy, 1.5/8) // 1%31 has probabilities 1/2, 1/4, 1/4.
	wantDim(t, &raw, symbolDensity, .25)
	wantDim(t, &decoded, entropy, 0) // 11
	wantDim(t, &decoded, numericPurity, 1)
	wantDim(t, &decoded, symbolDensity, 0)
}

func TestPlusIsViewSpecific(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		view       ragel.GrammarView
		density    float64
	}{
		{"literal", "a+a", ragel.PercentView, 1.0 / 3},
		{"space", "a+a", ragel.FormView, 0},
		{"escaped-literal", "a%2Ba", ragel.FormView, 1.0 / 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s ragel.GrammarStream
			s.Reset(vecplan.View(tc.view), nil)
			f := commitProjectorField(t, &s, 7, 29, tc.text)
			p := project(t, f, tc.view, 7, 29, 29+len(tc.text))
			wantDim(t, &p, symbolDensity, tc.density)
		})
	}
}

func TestNoViewSubstitution(t *testing.T) {
	raw := vecplan.Payload([]byte("58"))
	for _, view := range []ragel.GrammarView{ragel.PercentView, ragel.FormView, ragel.JSONView, 255} {
		if _, ok := projector.Project(raw, view); ok {
			t.Errorf("undeclared view %d accepted raw facts", view)
		}
	}

	// Equal bytes do not make the other decoders available.
	var s ragel.GrammarStream
	s.Reset(vecplan.View(ragel.FormView), nil)
	f := commitProjectorField(t, &s, 13, 9, "58")
	alias := project(t, f, ragel.FormView, 13, 9, 11)
	wantDim(t, &alias, numericPurity, 1)
	if _, ok := projector.Project(f, ragel.PercentView); ok {
		t.Error("percent request returned a form spelling")
	}
}

func TestRejectIncompleteTransformKeepRaw(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		view       ragel.GrammarView
		budget     int
		failure    ragel.GrammarStatus
	}{
		{"unfinished-percent", "x%4", ragel.PercentView, 0, ragel.Invalid},
		{"bad-form", "x%GG", ragel.FormView, 0, ragel.Invalid},
		{"short-json", "x\\u00", ragel.JSONView, 0, ragel.Invalid},
		{"derived-budget", "a%62c", ragel.PercentView, 2, ragel.Overflow | ragel.Truncated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan, err := vecplan.Compile(ragel.GrammarLimits{DerivedBytes: tc.budget})
			if err != nil {
				t.Fatal(err)
			}
			plan, err = plan.WithView(tc.view)
			if err != nil {
				t.Fatal(err)
			}
			var s ragel.GrammarStream
			s.Reset(plan, nil)
			f := commitProjectorField(t, &s, 11, 6, tc.text)
			if f.Derived.Transform&tc.failure != tc.failure {
				t.Fatalf("fixture did not exercise decoder failure %v: transform=%v", tc.failure, f.Derived.Transform)
			}
			if _, ok := projector.Project(f, tc.view); ok {
				t.Errorf("accepted derived spelling with transform status %v", f.Derived.Transform)
			}
			raw := project(t, f, ragel.RawView, 11, 6, 6+len(tc.text))
			wantDim(t, &raw, lengthLog, math.Log1p(float64(len(tc.text)))/math.Log(4097))
		})
	}
}
