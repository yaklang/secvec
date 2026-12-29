package secvec_tests

import (
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

const base = 37

type observation struct {
	facts  ragel.FieldFacts
	stats  ragel.GrammarStats
	events []ragel.GrammarEvent
}

// Feed an overwritten scratch byte in fragmented mode. A cursor may retain
// offsets and reduced state, never the caller's buffer for a future rescan.
func observe(t *testing.T, plan *ragel.GrammarPlan, input string, mode ragel.OutputMode, fragmented bool) observation {
	t.Helper()
	var s ragel.GrammarStream
	var r observation
	var output func(ragel.GrammarEvent)
	if mode == ragel.EvidenceOutput {
		output = func(e ragel.GrammarEvent) { r.events = append(r.events, e) }
	}
	s.Reset(plan, output)
	if mode == ragel.TreeOutput {
		if err := s.SetTree(make([]ragel.GrammarEvent, 128)); err != nil {
			t.Fatal(err)
		}
	}
	if s.Output() != mode {
		t.Fatalf("output=%d want=%d", s.Output(), mode)
	}
	if err := s.Begin(1, base); err != nil {
		t.Fatal(err)
	}
	if fragmented {
		var b [1]byte
		for i := 0; i < len(input); i++ {
			b[0] = input[i]
			if err := s.Feed(b[:]); err != nil {
				t.Fatal(err)
			}
			b[0] = 0
			before, status := s.Stats(), s.Status()
			if err := s.Feed(nil); err != nil || before != s.Stats() || s.Status() != status || status&ragel.Partial == 0 {
				t.Fatalf("empty chunk at %d changed state, status=%d err=%v", i, status, err)
			}
		}
	} else if err := s.Feed([]byte(input)); err != nil {
		t.Fatal(err)
	}
	f, err := s.End()
	if err != nil {
		t.Fatal(err)
	}
	r.facts, r.stats = f, s.Stats()
	if mode == ragel.TreeOutput {
		r.events = s.Nodes()
	}
	if len(r.events) != r.stats.Events || len(s.Nodes()) > 0 && mode != ragel.TreeOutput ||
		r.stats.Fields != 1 || r.stats.RawBytes != len(input) || f.RawStart != base || f.RawEnd != base+len(input) ||
		r.stats.MatcherSteps != r.stats.RawBytes+r.stats.DerivedBytes-r.stats.JoinedBytes {
		t.Fatalf("accounting: %+v events=%d interval=[%d,%d)", r.stats, len(r.events), f.RawStart, f.RawEnd)
	}
	return r
}

func TestFeatureExactArithmetic(t *testing.T) {
	// Each row is a complete expression. A zero denominator denotes an
	// unavailable constant, which differs from a proven false comparison.
	for _, tc := range []struct {
		in                            string
		num, den                      int64
		yes, no, unknown, assignments int
	}{
		{"total=(10-4)*3+2", 20, 1, 0, 0, 0, 1},
		{"20/5/2", 2, 1, 0, 0, 0, 0},
		{"20/(5/2)", 8, 1, 0, 0, 0, 0},
		{"-2*-3+4", 10, 1, 0, 0, 0, 0},
		{"(1.25-0.5)/3", 1, 4, 0, 0, 0, 0},
		{"0.1+0.2==0.3", 1, 1, 1, 0, 0, 0},
		{"1e-2*100>=1", 1, 1, 1, 0, 0, 0},
		{"(4+3)*2<14", 0, 1, 0, 1, 0, 0},
		{"7%4!=3", 0, 1, 0, 1, 0, 0},
		{"15/(3-3)<=4", 0, 0, 0, 0, 1, 0},
		{"size*2>5", 0, 0, 0, 0, 1, 0},
		{"3*4000000000000000000==0", 0, 0, 0, 0, 1, 0},
	} {
		t.Run(tc.in, func(t *testing.T) {
			full := observe(t, vecplan.AnyText(), tc.in, ragel.TreeOutput, false)
			v := full.facts.Raw.Expr
			if v.Last.Numerator != tc.num || v.Last.Denominator != tc.den ||
				v.True != tc.yes || v.False != tc.no || v.Unknown != tc.unknown || v.Assignments != tc.assignments {
				t.Fatalf("wrong expression summary %+v, expected %+v", v, tc)
			}
			if got := observe(t, vecplan.AnyText(), tc.in, ragel.EvidenceOutput, true); !reflect.DeepEqual(got, full) {
				t.Fatal("materialization or chunking changed reductions, spans or work")
			}
			summary := observe(t, vecplan.AnyText(), tc.in, ragel.SummaryOutput, true)
			if summary.facts != full.facts || summary.stats.Events != 0 || summary.stats.Dropped != 0 ||
				vecplan.Payload([]byte(tc.in)).Raw != full.facts.Raw {
				t.Fatal("summary and tree differ")
			}
		})
	}
}

func TestFeatureLocalCallWitness(t *testing.T) {
	const labels = vecplan.XSS | vecplan.JavaScript | vecplan.Network | vecplan.Callable
	for _, tc := range []struct {
		name, in string
		heads    []string
	}{
		{"member-and-inner", "client.axios(fetch(item))", []string{"fetch", "axios"}},
		{"argument-only", "print(axios)", nil},
		{"other-head", "axios print(item)", nil},
		{"case-sensitive", "Axios(item)", nil},
		{"boundary", "prefetch(item) fetch_name(item)", nil},
		{"quoted", "print(\"fetch(item)\")", nil},
		{"comment", "/* axios(item) */ print(item)", nil},
		{"late-activation", "axios" + strings.Repeat(" ", 64) + "(item)", []string{"axios"}},
		{"over-gap", "axios" + strings.Repeat(" ", 65) + "(item)", nil},
		{"repeated", "fetch(item) fetch(other)", []string{"fetch", "fetch"}},
		{"truncated", "fetch(item) axios(", []string{"fetch"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := observe(t, vecplan.AnyText(), tc.in, ragel.TreeOutput, true)
			var heads []string
			for i, e := range got.events {
				if e.Node != i+1 || e.Right < 0 || e.Left < 0 || e.Right >= e.Node || e.Left >= e.Node ||
					e.Start < 0 || e.End < e.Start || e.End > len(tc.in) || e.RawStart != base+e.Start || e.RawEnd != base+e.End {
					t.Fatalf("bad event references or span %+v", e)
				}
				if e.Kind != ragel.GrammarRelation || e.Rule != vecplan.NetworkCall {
					continue
				}
				if e.Left == 0 || e.Right == 0 || e.Head.Start < e.Start || e.Head.End <= e.Head.Start || e.Head.End > e.End ||
					e.Class&labels != labels || e.Quoted || e.Comment {
					t.Fatalf("unbound relation %+v", e)
				}
				head := tc.in[e.Head.Start:e.Head.End]
				wantID := map[string]ragel.WordID{"axios": vecplan.Axios, "fetch": vecplan.Fetch}[head]
				call, args := got.events[e.Left-1], got.events[e.Right-1]
				if wantID == 0 || e.Word != wantID || call.Kind != ragel.GrammarCall || args.Kind != ragel.GrammarArguments ||
					call.Rule != vecplan.Call || call.Right != args.Node || call.Head != e.Head || call.Body != e.Body || args.Body != e.Body ||
					call.Word != e.Word || call.Class != e.Class || e.Body.Start != args.Start+1 || e.Body.End != args.End-1 {
					t.Fatalf("head or arguments detached from call: %+v %+v %+v", e, call, args)
				}
				heads = append(heads, head)
			}
			if !reflect.DeepEqual(heads, tc.heads) || vecplan.Project(got.facts.Raw).Has(vecplan.NetworkCall) != (len(tc.heads) > 0) {
				t.Fatalf("network heads=%v want %v, starts=%d", heads, tc.heads, got.stats.IslandStarts)
			}
			if tc.name == "truncated" && got.facts.Status&(ragel.Invalid|ragel.Recovered) != ragel.Invalid|ragel.Recovered {
				t.Fatalf("unfinished second call lost status %d", got.facts.Status)
			}
		})
	}
}
