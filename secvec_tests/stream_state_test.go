package secvec_tests

import (
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

func commit(t *testing.T, s *ragel.GrammarStream, role ragel.Role, start int, chunks ...string) ragel.FieldFacts {
	t.Helper()
	if err := s.Begin(role, start); err != nil {
		t.Fatal(err)
	}
	for _, chunk := range chunks {
		if err := s.Feed([]byte(chunk)); err != nil {
			t.Fatal(err)
		}
	}
	f, err := s.End()
	if err != nil {
		t.Fatal(err)
	}
	if f.Role != role || f.RawStart != start || f.RawEnd != start+f.Raw.Bytes || f.Status&(ragel.Pending|ragel.Partial) != 0 {
		t.Fatalf("bad commitment role=%d offset=%d status=%d", f.Role, f.RawStart, f.Status)
	}
	return f
}

// Old morpheme/field_test.go: TestTransportFlushesEveryKindOfCarry and
// TestDecodedQuoteKeepsOriginalHalfOpenSpan.
func TestFeatureFieldCarry(t *testing.T) {
	for _, tc := range []struct {
		name, first, second string
		view                ragel.GrammarView
	}{
		{"word", "ax", "ios(item)", ragel.RawView},
		{"callee", "fetch", "(item)", ragel.RawView},
		{"number", "12e", "3", ragel.RawView},
		{"operator", "2+", "3", ragel.RawView},
		{"quote", "\"open", "word", ragel.RawView},
		{"call", "print(", "name)", ragel.RawView},
		{"percent", "a%4", "1", ragel.PercentView},
		{"json", "note\\u0", "041", ragel.JSONView},
		{"comment", "/* note", "item", ragel.RawView},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s ragel.GrammarStream
			p := vecplan.View(tc.view)
			s.Reset(p, nil)
			left := commit(t, &s, 1, base, tc.first)
			start := left.RawEnd + 1
			right := commit(t, &s, 2, start, tc.second)
			var fresh ragel.GrammarStream
			fresh.Reset(p, nil)
			if right != commit(t, &fresh, 2, start, tc.second) || s.Stats().Fields != 2 || s.Stats().RawBytes != len(tc.first)+len(tc.second) {
				t.Fatal("carry entered the next transport field")
			}
			if tc.view != ragel.RawView && left.Derived.Transform&(ragel.Invalid|ragel.Recovered) != ragel.Invalid|ragel.Recovered {
				t.Fatalf("truncated escape reported as complete: %d", left.Derived.Transform)
			}
			// ExpressionFacts owns local errors. A missing exponent is
			// invalid there and cannot damage the committed wire field.
			if tc.name == "number" && (left.Raw.Expr.Status != ragel.Invalid|ragel.Recovered ||
				left.Raw.Expr.Numbers != 0 || left.Status != 0 || left.Raw.Status != 0) {
				t.Fatalf("incomplete exponent: expr=%+v raw=%d field=%d", left.Raw.Expr, left.Raw.Status, left.Status)
			}
		})
	}
}

func TestFeaturePendingAndEOF(t *testing.T) {
	var s ragel.GrammarStream
	var events []ragel.GrammarEvent
	s.Reset(vecplan.AnyText(), func(e ragel.GrammarEvent) { events = append(events, e) })
	if err := s.Begin(7, base); err != nil {
		t.Fatal(err)
	}
	if err := s.Feed([]byte("axios")); err != nil {
		t.Fatal(err)
	}
	if s.Status()&ragel.Pending == 0 || s.Stats().IslandStarts != 0 || len(events) != 0 {
		t.Fatal("unconfirmed word committed before right boundary")
	}
	if err := s.Feed([]byte("_extra")); err != nil {
		t.Fatal(err)
	}
	f, err := s.End()
	if err != nil || f.Raw.Has(vecplan.Axios) || f.Raw.Expr.State != ragel.Dormant {
		t.Fatalf("bad delayed boundary %v", err)
	}
	if _, err = s.End(); err == nil {
		t.Fatal("duplicate EOF accepted")
	}
	if err = s.Feed(nil); err == nil {
		t.Fatal("feed after EOF accepted")
	}
	if s.Stats().Fields != 1 {
		t.Fatal("rejected EOF committed a field")
	}
	events = nil
	f = commit(t, &s, 8, base+20, "ax", "", "ios")
	if !f.Raw.Has(vecplan.Axios) || s.Stats().IslandStarts != 0 || len(events) != 2 || events[0].Kind != ragel.GrammarWord || events[1].Kind != ragel.GrammarIdentifier {
		t.Fatalf("pending final word did not commit exactly once: %+v", events)
	}
	for _, tc := range []struct {
		text  string
		state ragel.ProjectionState
	}{
		{"paper", ragel.Dormant}, {"2+", ragel.NoMatch}, {"2+3", ragel.Committed},
	} {
		if v := commit(t, &s, 9, base+30, tc.text).Raw.Expr; v.State != tc.state {
			t.Errorf("%q state=%d want=%d", tc.text, v.State, tc.state)
		}
	}
}

func TestFeatureResourceRecovery(t *testing.T) {
	plan, err := vecplan.Compile(ragel.GrammarLimits{Events: 4, Depth: 2, DerivedBytes: 5})
	if err != nil {
		t.Fatal(err)
	}
	plan, err = plan.WithView(ragel.PercentView)
	if err != nil {
		t.Fatal(err)
	}
	var s ragel.GrammarStream
	var nodes [8]ragel.GrammarEvent
	s.Reset(plan, nil)
	if err = s.SetTree(nodes[:]); err != nil {
		t.Fatal(err)
	}
	// The sixth byte exhausts the derived budget before the right
	// boundary. A clipped prefix cannot be committed as a whole word.
	f := commit(t, &s, 1, base, "axios", "z")
	if f.Raw.Has(vecplan.Axios) || f.Derived.Has(vecplan.Axios) || f.Derived.Bytes != 5 ||
		f.Derived.Transform&(ragel.Overflow|ragel.Truncated) != ragel.Overflow|ragel.Truncated || f.Derived.Expr.State != ragel.Uncertain {
		t.Fatalf("clipped prefix became evidence: %+v", f.Derived)
	}
	f = commit(t, &s, 2, base+10, "a(b(c(x))); ", "fetch(item)")
	if f.Raw.Status&(ragel.Overflow|ragel.Recovered) != ragel.Overflow|ragel.Recovered || !vecplan.Project(f.Raw).Has(vecplan.NetworkCall) ||
		s.Stats().Dropped == 0 || s.Stats().Events != 4 || len(s.Nodes()) != 4 || s.Stats().DerivedBytes != 5 || s.Stats().MaxDepth > 2 {
		t.Fatalf("local failure or budget leaked: status=%d stats=%+v", f.Raw.Status, s.Stats())
	}
	s.Reset(plan, nil)
	f = commit(t, &s, 1, base, "2%2B3")
	if f.Status != 0 || f.Derived.Expr.Last != (ragel.Constant{Numerator: 5, Denominator: 1}) || len(s.Nodes()) != 0 || s.Stats().Dropped != 0 ||
		s.Stats().Fields != 1 || s.Stats().DerivedBytes != 3 || s.Stats().JoinedBytes != 1 || s.Stats().MatcherSteps != 7 {
		t.Fatalf("reset lost fresh budget or retained old facts: status=%d stats=%+v", f.Status, s.Stats())
	}
}

func TestFeatureRoleDependencies(t *testing.T) {
	const control, body, other ragel.Role = 1, 2, 3
	const enabled, mark, choice ragel.FactID = 1, 2, 3
	// Only a committed control field can select the decoder. An
	// unsubscribed condition is unknown, so Select must not choose Else.
	p, err := ragel.CompileSchema(ragel.Schema{
		Words: []ragel.Word{{ID: 1, Text: "form", Match: ragel.WordExact}, {ID: 2, Text: "blue sky", Match: ragel.WordExact}},
		Grammar: ragel.Grammar{
			Rules: []ragel.Production{
				{ID: enabled, Export: true, Test: ragel.AllOf(ragel.InRole(control), ragel.HasWord(1))},
				ragel.When(mark, ragel.DecodedWord(2)),
				ragel.When(choice, ragel.If(ragel.Ref(mark), ragel.Always()).Else(ragel.Condition{})),
			},
			Triggers: []ragel.Trigger{{When: ragel.AllOf(ragel.InRole(body), ragel.Prior(enabled)), Enable: ragel.ProjectForm}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var s ragel.GrammarStream
	for pass := 0; pass < 2; pass++ {
		s.Reset(p, nil)
		commit(t, &s, other, 0, "form")
		cold := commit(t, &s, body, 5, "blue+sky")
		if _, known := cold.Get(choice); known || cold.Raw.Expr.State != ragel.Unsubscribed || s.Stats().DerivedBytes != 0 {
			t.Fatal("uncommitted role activated a view")
		}
		commit(t, &s, control, 14, "fo", "rm")
		for i, tail := range []string{"sky", "sea"} {
			f := commit(t, &s, body, 20+i*10, "blue+", tail)
			if got, known := f.Get(choice); !known || got != (i == 0) || f.Derived.View != ragel.FormView {
				t.Fatalf("choice=%t known=%t", got, known)
			}
		}
		sibling := commit(t, &s, other, 42, "blue+sky")
		if _, known := sibling.Get(choice); known {
			t.Fatal("sibling role used body facts")
		}
	}
}

func TestFeatureBoundedWorkAndAllocation(t *testing.T) {
	// Counting symbols is deterministic and independent of machine speed.
	for _, text := range []string{"plain ", "cost(a) ", "fetch(item) "} {
		for _, n := range []int{1, 4, 16, 64} {
			x := strings.Repeat(text, n)
			r := observe(t, vecplan.View(ragel.FormView), x, ragel.SummaryOutput, true)
			starts := n
			if text == "plain " {
				starts = 0
			}
			if r.stats.JoinedBytes != len(x) || r.stats.MatcherSteps != len(x) || r.stats.IslandStarts != starts || r.stats.Dropped != 0 {
				t.Fatalf("unexpected work for %d copies of %q: %+v", n, text, r.stats)
			}
		}
	}
	// Only allocation counts, no timing or performance measurement.
	raw := []byte("GET /?a=2%2B3 HTTP/1.1\r\nCookie: pref=light\r\n\r\n")
	var c ragel.MachineCursor
	var fields int
	sink := func(f ragel.MachineField) {
		if f.Role == plans.QueryValue && f.Derived.Expr.Last.Numerator == 5 {
			fields++
		}
	}
	if n := testing.AllocsPerRun(16, func() {
		fields = 0
		if err := c.Reset(plans.Request(), 0, sink); err != nil {
			t.Fatal(err)
		}
		if n, err := c.Feed(raw, true); err != nil || n != len(raw) || fields != 1 {
			t.Fatal("wrong field count during allocation check")
		}
	}); n != 0 {
		t.Fatalf("steady-state allocations=%g", n)
	}
}

func TestFeatureBoundedEvidence(t *testing.T) {
	in := "(2+3)*4"
	r := observe(t, vecplan.AnyText(), in, ragel.TreeOutput, true)
	events := r.events
	if len(events) == 0 {
		t.Fatal("missing nodes")
	}
	root := events[len(events)-1]
	if root.Op != ragel.Times || root.Left <= 0 || root.Left >= root.Node || root.Right <= 0 || root.Right >= root.Node {
		t.Fatalf("bad root %+v", root)
	}
	group := events[root.Left-1]
	if group.Kind != ragel.GrammarGrouped || group.Left <= 0 || group.Left >= group.Node || events[group.Left-1].Op != ragel.Add ||
		events[root.Right-1].Kind != ragel.GrammarNumber || group.Start != 0 || group.End != 5 || root.Value.Numerator != 20 {
		t.Fatalf("wrong grouped expression %+v", group)
	}
	if !reflect.DeepEqual(observe(t, vecplan.AnyText(), in, ragel.EvidenceOutput, false), r) {
		t.Fatal("evidence and tree differ")
	}
}
