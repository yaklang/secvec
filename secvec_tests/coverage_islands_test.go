//go:build minirehs_regions

package secvec_tests

import (
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// Only the completed call that owns its own head should produce a
// relation. Identical spelling in another argument is an independent node.
func TestCoveragePayloadArgumentLists(t *testing.T) {
	type span struct {
		index int
		word  ragel.WordID
		body  string
	}
	const labels = vecplan.JavaScript | vecplan.Network | vecplan.Callable
	for _, tc := range []struct {
		name, text string
		want       []span
	}{
		{"pair", "cart(fetch(mint),axios(tea))", []span{{5, vecplan.Fetch, "mint"}, {17, vecplan.Axios, "tea"}}},
		{"repeat", "row(fetch(mint),fetch(mint))", []span{{4, vecplan.Fetch, "mint"}, {16, vecplan.Fetch, "mint"}}},
		{"inner", "axios(row(leaf),fetch(tea))", []span{{16, vecplan.Fetch, "tea"}, {0, vecplan.Axios, "row(leaf),fetch(tea)"}}},
		{"quoted", "cart(\"fetch(mint)\",axios(tea))", []span{{19, vecplan.Axios, "tea"}}},
		{"partial", "cart(fetch(mint),axios(tea", []span{{5, vecplan.Fetch, "mint"}}},
		{"argument-only", "cart(fetch,axios)", nil},
		{"spaced", "cart(fetch, (mint), axios, (tea))", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := observe(t, vecplan.AnyText(), tc.text, ragel.TreeOutput, true)
			var local []span
			for _, e := range got.events {
				if e.Kind != ragel.GrammarRelation || e.Rule != vecplan.NetworkCall {
					continue
				}
				if e.Left <= 0 || e.Right <= 0 || e.Left >= e.Node || e.Right >= e.Node || e.Node > len(got.events) {
					t.Fatal("invalid local call references")
				}
				args, call := got.events[e.Right-1], got.events[e.Left-1]
				if args.Kind != ragel.GrammarArguments || call.Kind != ragel.GrammarCall || call.Right != args.Node || call.Body != args.Body || e.Body != args.Body ||
					e.Class&labels != labels || call.Word != e.Word || e.Head != call.Head || e.Head.End != args.Start || e.Head.Start != e.Start ||
					e.Body.Start != e.Head.End+1 || e.Body.End+1 != e.End || e.Body.RawStart != base+e.Body.Start || e.Body.RawEnd != base+e.Body.End ||
					e.Body.End < e.Body.Start || e.Body.Start < 0 || e.Body.End > len(tc.text) {
					t.Fatalf("argument list crossed a call boundary at node %d", e.Node)
				}
				local = append(local, span{e.Head.Start, e.Word, tc.text[e.Body.Start:e.Body.End]})
			}
			if !reflect.DeepEqual(local, tc.want) || vecplan.Project(got.facts.Raw).Has(vecplan.NetworkCall) != (len(tc.want) > 0) {
				t.Errorf("head or argument ownership mismatch, got %v want %v", local, tc.want)
			}
			if tc.name == "partial" && got.facts.Raw.Status&(ragel.Invalid|ragel.Recovered) != ragel.Invalid|ragel.Recovered {
				t.Error("partial argument did not leave local recovery status")
			}
		})
	}
}

// The dictionary contains an overlapping suffix and an interior word.
// Activation of one subscription may not cancel another at the same byte.
func TestCoveragePayloadOverlappingWords(t *testing.T) {
	words, err := ragel.JoinWords([]ragel.Word{
		{ID: 1, Text: "paper", Match: ragel.WordPrefix, Class: 1},
		{ID: 2, Text: "per", Match: ragel.WordSuffix, Class: 2},
		{ID: 3, Text: "ape", Match: ragel.WordContains, Class: 4},
		{ID: 4, Text: "paper", Match: ragel.WordExact, Class: 8},
		{ID: 5, Text: "paper", Match: ragel.WordBoundary, Class: 16},
	}, []ragel.Word{{ID: 5, Text: "paper", Match: ragel.WordBoundary, Class: 32}})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := ragel.CompileSchema(ragel.Schema{Words: words})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		in      string
		mask    uint64
		classes ragel.Class
	}{
		{"paper", 31, 63}, {"papers", 5, 5}, {"paper tray", 21, 53}, {"tray paper", 22, 54}, {"wallpaper", 6, 6},
		{"paperwork", 5, 5}, {"(paper)", 20, 52}, {"aper", 6, 6}, {"per", 2, 2}, {"pap", 0, 0}, {"PAPER", 0, 0},
	} {
		t.Run(tc.in, func(t *testing.T) {
			var cursor ragel.GrammarStream
			for cut := 0; cut <= len(tc.in); cut++ {
				var hits uint64
				cursor.Reset(plan, func(e ragel.GrammarEvent) {
					if e.Kind != ragel.GrammarWord {
						return
					}
					if e.Word < 1 || e.Word > 5 {
						t.Fatalf("unregistered word ID %d", e.Word)
					}
					flag := uint64(1) << (e.Word - 1)
					text := [...]string{"", "paper", "per", "ape", "paper", "paper"}[e.Word]
					start := strings.Index(tc.in, text)
					if start < 0 || hits&flag != 0 || e.RawStart != base+start || e.RawEnd != base+start+len(text) || e.Start != start || e.End != start+len(text) ||
						e.Word == 5 && e.Class != 48 {
						t.Errorf("overlapping word %d lost identity at cut %d", e.Word, cut)
					}
					hits |= flag
				})
				f := commit(t, &cursor, 1, base, tc.in[:cut], tc.in[cut:])
				if hits != tc.mask || f.Raw.Words != tc.mask || f.Raw.Classes != tc.classes || cursor.Stats().MatcherSteps != len(tc.in) || cursor.Stats().IslandStarts != 0 {
					t.Errorf("overlapping terminal at split %d words=%b classes=%d cost=%d", cut, hits, f.Raw.Classes, cursor.Stats().MatcherSteps)
				}
			}
		})
	}
}

func TestCoveragePayloadDerivedBudget(t *testing.T) {
	// The decoded word is five bytes. The original spelling is seven.
	// Ending on the last allowed byte differs from clipping before EOF.
	const text = "bl%75es"
	for _, limit := range []int{4, 5, 6} {
		t.Run(strconv.Itoa(limit), func(t *testing.T) {
			p, err := vecplan.Compile(ragel.GrammarLimits{DerivedBytes: limit})
			if err != nil {
				t.Fatal(err)
			}
			p, err = p.WithView(ragel.PercentView)
			if err != nil {
				t.Fatal(err)
			}
			var stream ragel.GrammarStream
			for cut := 0; cut <= len(text); cut++ {
				stream.Reset(p, nil)
				f := commit(t, &stream, 1, base, text[:cut], text[cut:])
				clipped := limit < 5
				const flags = ragel.Overflow | ragel.Truncated
				wantStatus := ragel.GrammarStatus(0)
				if clipped {
					wantStatus = flags
				}
				if f.Derived.Transform&flags != wantStatus || f.Derived.Bytes != min(limit, 5) || f.Raw.Bytes != len(text) || f.RawEnd != base+len(text) ||
					f.Derived.Mask != coverageAlphabet("blues"[:min(limit, 5)]) {
					t.Errorf("derived byte budget at split %d, emitted=%d flags=%d", cut, f.Derived.Bytes, f.Derived.Transform)
				}
				stream.Reset(p, nil)
				fresh := commit(t, &stream, 2, base+len(text)+1, "mint")
				if fresh.Status != 0 || fresh.Derived.Transform != 0 || fresh.Derived.Bytes != 4 || stream.Stats().MatcherSteps != 4 || stream.Stats().JoinedBytes != 4 {
					t.Fatal("previous decode budget crossed a workspace reset")
				}
			}
		})
	}
}
