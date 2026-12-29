package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// The same trie path serves whole field, prefix, suffix, contains and
// identifier boundary subscribers. A second label must not start a matcher.
func TestFeatureLexicalSubscriptions(t *testing.T) {
	const exact, prefix, suffix, contains, whole, fold uint64 = 1, 2, 4, 8, 16, 32
	words, err := ragel.JoinWords([]ragel.Word{
		{ID: 1, Text: "mint", Match: ragel.WordExact},
		{ID: 2, Text: "mint", Match: ragel.WordPrefix},
		{ID: 3, Text: "mint", Match: ragel.WordSuffix},
		{ID: 4, Text: "mint", Match: ragel.WordContains},
		{ID: 5, Text: "mint", Match: ragel.WordBoundary, Class: 1},
		{ID: 6, Text: "MiNt", Match: ragel.WordBoundary, FoldASCII: true, Class: 4},
	}, []ragel.Word{
		{ID: 5, Text: "mint", Match: ragel.WordBoundary, Class: 2},
		{ID: 6, Text: "MINT", Match: ragel.WordBoundary, FoldASCII: true, Class: 8},
	})
	if err != nil || len(words) != 6 {
		t.Fatal("word subscriptions not merged", err)
	}
	for _, bad := range []ragel.Word{
		{ID: 5, Text: "mint", Match: ragel.WordContains},
		{ID: 5, Text: "mint", Match: ragel.WordBoundary, FoldASCII: true},
		{ID: 5, Text: "rose", Match: ragel.WordBoundary},
	} {
		if _, err = ragel.JoinWords(words, []ragel.Word{bad}); err == nil {
			t.Fatal("conflicting word identity accepted")
		}
	}
	p, err := ragel.CompileSchema(ragel.Schema{Words: words})
	if err != nil {
		t.Fatal(err)
	}
	clear(words)
	for _, tc := range []struct {
		in      string
		mask    uint64
		classes ragel.Class
	}{
		{"mint", exact | prefix | suffix | contains | whole | fold, 15},
		{"minty", prefix | contains, 0},
		{"peppermint", suffix | contains, 0},
		{"_mint_", contains, 0},
		{"mint_1", prefix | contains, 0},
		{"mint色", prefix | contains, 0},
		{"绿mint", suffix | contains, 0},
		{"MINT", fold, 12},
		{"(mint)", contains | whole | fold, 15},
		{"mint mint", prefix | suffix | contains | whole | fold, 15},
		{"mi nt", 0, 0},
	} {
		t.Run(tc.in, func(t *testing.T) {
			// Keep the event oracle independent of the instrumentation:
			// absent matcher counts must not prevent checking the events.
			var s ragel.GrammarStream
			var tree [16]ragel.GrammarEvent
			s.Reset(p, nil)
			if err := s.SetTree(tree[:]); err != nil {
				t.Fatal(err)
			}
			if err := s.Begin(1, base); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < len(tc.in); i++ {
				if err := s.Feed([]byte(tc.in[i : i+1])); err != nil {
					t.Fatal(err)
				}
			}
			f, err := s.End()
			if err != nil || f.RawStart != base || f.RawEnd != base+len(tc.in) || s.Stats().Fields != 1 ||
				s.Stats().RawBytes != len(tc.in) || s.Stats().Events != len(s.Nodes()) || s.Stats().Dropped != 0 {
				t.Fatalf("field accounting err=%v stats=%+v", err, s.Stats())
			}
			got := observation{facts: f, events: s.Nodes(), stats: s.Stats()}
			var mask uint64
			for _, e := range got.events {
				if e.Kind != ragel.GrammarWord {
					continue
				}
				bit := uint64(1) << (e.Word - 1)
				if mask&bit != 0 || e.End-e.Start != 4 || e.RawStart != base+e.Start || e.RawEnd != base+e.End || e.Word == 5 && e.Class != 3 || e.Word == 6 && e.Class != 12 {
					t.Errorf("stale label, duplicate dispatch or bad offset %+v", e)
				}
				mask |= bit
			}
			if mask != tc.mask || got.facts.Raw.Words != tc.mask || got.facts.Raw.Classes != tc.classes || got.stats.IslandStarts != 0 {
				t.Errorf("events=%b words=%b classes=%x steps=%d islands=%d", mask, got.facts.Raw.Words, got.facts.Raw.Classes, got.stats.MatcherSteps, got.stats.IslandStarts)
			}
			if got.stats.MatcherSteps != len(tc.in) {
				t.Errorf("word-only matcher steps=%d, want %d", got.stats.MatcherSteps, len(tc.in))
			}
		})
	}
}

func TestFeatureBoundedCallSubscriptions(t *testing.T) {
	const left, right ragel.Class = 1, 2
	p, err := ragel.CompileSchema(ragel.Schema{
		Words: []ragel.Word{
			{ID: 1, Text: "read", Match: ragel.WordBoundary, Class: left},
			{ID: 2, Text: "send", Match: ragel.WordBoundary, Class: right},
			{ID: 3, Text: "copy", Match: ragel.WordBoundary, Class: left | right},
		},
		Islands: &ragel.IslandSpec{
			Sequences: []ragel.GroupSequence{{ID: 1, Open: '(', Gap: " ", MaxGap: 2}},
			Relations: []ragel.HeadRelation{{ID: 2, Ref: 1, RequireAll: left | right}},
		},
		Grammar: ragel.Grammar{Triggers: []ragel.Trigger{{When: ragel.InRole(2), Enable: ragel.ProjectIslands}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		in               string
		role             ragel.Role
		calls, relations int
	}{
		{"copy(item)", 1, 0, 0},
		{"read send(item)", 2, 1, 0},
		{"read(send(item))", 2, 2, 0},
		{"copy  (item)", 2, 1, 1},
		{"copy   (item)", 2, 0, 0},
		{"copy\t(item)", 2, 0, 0},
		{"copy(item) copy(item)", 2, 2, 2},
		{"copy", 2, 0, 0},
	} {
		t.Run(tc.in, func(t *testing.T) {
			var s ragel.GrammarStream
			calls, relations := 0, 0
			s.Reset(p, func(e ragel.GrammarEvent) {
				switch e.Kind {
				case ragel.GrammarCall:
					calls++
				case ragel.GrammarRelation:
					relations++
					if e.Rule != 2 || e.Word != 3 || e.Class != left|right {
						t.Errorf("relation used a different head %+v", e)
					}
				}
			})
			f := commit(t, &s, tc.role, base, tc.in[:2], tc.in[2:])
			if f.Raw.Classes != left|right || calls != tc.calls || relations != tc.relations || tc.role == 1 && s.Stats().IslandStarts != 0 {
				t.Errorf("calls=%d relations=%d classes=%x starts=%d", calls, relations, f.Raw.Classes, s.Stats().IslandStarts)
			}
			if s.Stats().MatcherSteps != len(tc.in) {
				t.Errorf("role %d matcher steps=%d, want %d", tc.role, s.Stats().MatcherSteps, len(tc.in))
			}
		})
	}
}

// A completed child has its own identity and half-open evidence even
// if EOF interrupts the containing expression.
func TestFeaturePartialParentKeepsChild(t *testing.T) {
	for _, tc := range []struct {
		view      ragel.GrammarView
		raw, part string
	}{
		{ragel.RawView, "box(fetch(item)", "fetch(item)"},
		{ragel.PercentView, "box(fetch(blue%20item)", "fetch(blue item)"},
		{ragel.FormView, "box(fetch(blue+item)", "fetch(blue item)"},
		{ragel.JSONView, "box(fetch(blue\\u0020item)", "fetch(blue item)"},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			got := observe(t, vecplan.View(tc.view), tc.raw, ragel.TreeOutput, true)
			v := got.facts.Raw
			if tc.view != ragel.RawView {
				v = got.facts.Derived
			}
			if v.Status&(ragel.Invalid|ragel.Recovered) != ragel.Invalid|ragel.Recovered || !vecplan.Project(v).Has(vecplan.NetworkCall) {
				t.Fatalf("lost complete child at interrupted EOF: status=%d facts=%x", v.Status, v.Islands)
			}
			calls, relations := 0, 0
			for _, e := range got.events {
				if e.View != tc.view && !(tc.view != ragel.RawView && e.Also == tc.view) {
					continue
				}
				switch e.Kind {
				case ragel.GrammarCall:
					calls++
				case ragel.GrammarRelation:
					relations++
				default:
					continue
				}
				if e.Word != vecplan.Fetch || e.Start != 4 || e.End != 4+len(tc.part) || e.Head.Start != 4 || e.Head.End != 9 || e.RawStart != base+4 || e.RawEnd != base+len(tc.raw) || e.Body.RawStart != base+10 || e.Body.RawEnd != base+len(tc.raw)-1 {
					t.Errorf("detached or incorrectly decoded child %+v", e)
				}
			}
			if calls != 1 || relations != 1 {
				t.Errorf("calls=%d relations=%d", calls, relations)
			}
		})
	}
}
