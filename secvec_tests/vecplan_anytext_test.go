package secvec_tests

import (
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

type sample struct {
	events []ragel.GrammarEvent
	facts  ragel.FieldFacts
	stats  ragel.GrammarStats
}

func run(t *testing.T, p *ragel.GrammarPlan, text string, cut int) sample {
	t.Helper()
	var s ragel.GrammarStream
	var r sample
	s.Reset(p, func(e ragel.GrammarEvent) { r.events = append(r.events, e) })
	if err := s.Begin(17, 8); err != nil {
		t.Fatal(err)
	}
	for _, chunk := range []string{text[:cut], text[cut:]} {
		if err := s.Feed([]byte(chunk)); err != nil {
			t.Fatal(err)
		}
	}
	f, err := s.End()
	if err != nil {
		t.Fatal(err)
	}
	r.facts, r.stats = f, s.Stats()
	return r
}

func TestAnyText(t *testing.T) {
	for _, s := range []string{"axios(url)", "axios (url)", "fetch(fetch(x))", "axios", "longaxios(x)", "axios_extra(x)", "AXIOS(x)", "'axios(url)'", "axios(", "axios eval(x)", "axios;f(x)", "axios() axios(url)", "SeLeCt", "eval(x)", "axios" + strings.Repeat(" ", 65) + "()"} {
		got := run(t, vecplan.AnyText(), s, 0)
		e := vecplan.Project(got.facts.Raw)
		want := s == "axios(url)" || s == "axios (url)" || s == "fetch(fetch(x))" || s == "axios() axios(url)"
		if e.Has(vecplan.NetworkCall) != want {
			t.Errorf("%q got %+v", s, e)
		}
		if s == "axios(" && e.Status&ragel.Invalid == 0 {
			t.Error("incomplete group")
		}
		if s == "'axios(url)'" && (len(got.events) != 2 || got.events[0].Kind != ragel.GrammarWord || !got.events[0].Quoted || got.events[0].Start != 1 || got.events[0].End != 6 || got.events[1].Kind != ragel.GrammarQuoted || !got.events[1].Quoted || got.events[1].Start != 0 || got.events[1].End != len(s)) {
			t.Error("missing quoted context")
		}
		if s == "SeLeCt" && e.Labels != vecplan.SQLi|vecplan.SQL|vecplan.Statement {
			t.Error("folding")
		}
		if s == "eval(x)" && e.Labels&(vecplan.XSS|vecplan.CMDi) != vecplan.XSS|vecplan.CMDi {
			t.Error("cross-family label loss")
		}
		if s == "axios" && got.stats.IslandStarts != 0 {
			t.Error("speculative activation")
		}
		if s == "axios() axios(url)" && got.stats.IslandStarts != 2 {
			t.Error("repeated head lost")
		}
		for i := 1; i <= len(s); i++ {
			if r := run(t, vecplan.AnyText(), s, i); !reflect.DeepEqual(r, got) {
				t.Fatalf("cut %d in %q", i, s)
			}
		}
	}
}

func TestLocalWitness(t *testing.T) {
	const input = "axios(url)"
	r := run(t, vecplan.AnyText(), input, 3)
	if r.stats.MatcherSteps != len(input) || r.stats.IslandStarts != 1 {
		t.Fatal(r.stats)
	}
	var kinds [16]int
	for _, v := range r.events {
		kinds[v.Kind]++
		if v.Kind == ragel.GrammarRelation {
			if v.Head.RawStart != 8 || v.Head.RawEnd != 13 || v.Body.RawStart != 14 || v.Body.RawEnd != 17 || v.RawStart != 8 || v.RawEnd != 18 || v.Class != vecplan.XSS|vecplan.JavaScript|vecplan.Network|vecplan.Callable || v.Rule != vecplan.NetworkCall {
				t.Fatalf("%+v", v)
			}
		}
	}
	if kinds[ragel.GrammarIdentifier] != 2 || kinds[ragel.GrammarWord] != 1 || kinds[ragel.GrammarCall] != 1 || kinds[ragel.GrammarArguments] != 1 || kinds[ragel.GrammarRelation] != 1 {
		t.Fatal(kinds)
	}
}

func TestViewAndBudgets(t *testing.T) {
	for _, s := range []string{"axios(a)", "ax%69os%28a%29", "a%Z axios(a)"} {
		p := vecplan.View(ragel.PercentView)
		r := run(t, p, s, 0)
		if !vecplan.Project(r.facts.Derived).Has(vecplan.NetworkCall) {
			t.Fatalf("%q missing derived", s)
		}
		if r.stats.MatcherSteps != len(s)+r.stats.DerivedBytes-r.stats.JoinedBytes {
			t.Fatal(r.stats)
		}
		if s == "axios(a)" && r.stats.JoinedBytes != len(s) {
			t.Fatal(r.stats)
		}
		for cut := 1; cut <= len(s); cut++ {
			if !reflect.DeepEqual(run(t, p, s, cut), r) {
				t.Fatal(s, cut)
			}
		}
	}
	p, err := vecplan.Compile(ragel.GrammarLimits{Depth: 1, Events: 2, DerivedBytes: 3})
	if err != nil {
		t.Fatal(err)
	}
	p, err = p.WithView(ragel.FormView)
	if err != nil {
		t.Fatal(err)
	}
	got := run(t, p, "outer(nested()) fetch(a)", 7)
	if got.stats.Dropped == 0 || got.facts.Derived.Status&ragel.Overflow == 0 || got.facts.Raw.Status&ragel.Overflow == 0 || !vecplan.Project(got.facts.Raw).Has(vecplan.NetworkCall) {
		t.Fatal(got.stats, got.facts)
	}
}
