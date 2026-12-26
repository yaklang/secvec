//go:build minirehs_regions

package secvec

import (
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/morpheme"
)

type islandExample struct {
	name, text string
	mode       morpheme.InputMode
	view       islandView
}

func syntheticIslandExamples() []islandExample {
	const row = `{"product":"Green tea","warehouse":"North","quantity":24,"ready":true}`
	records := "[" + strings.Repeat(row+",", 5) + row + "]"
	const note = "Store receipt 21, spring collection, published on 12 May. "
	const east = "目录名称和展示颜色，春季绿茶与糕点。"
	varied := strings.Repeat("catalog.item(productId, quantity, price) = total; ", 8)
	plain := islandView{singleView: true}
	doc := islandView{singleView: true, activeGrammars: LampsToActiveGrammars(LampBit(LampJSONMembers), false)}
	form := url.QueryEscape(records)
	return []islandExample{
		{"Short", "Summer item 123", morpheme.ModeJSON, plain},
		{"Description", strings.Repeat(note, 7), morpheme.ModeJSON, plain},
		{"Names", strings.Repeat("lightBlueNotesOneTwoThreeFourFive00345 ", 10), morpheme.ModeJSON, plain},
		{"Record", records, morpheme.ModeJSON, doc},
		{"Layout", strings.Repeat("size: medium\ncolor: blue\n", 12), morpheme.ModeJSON, islandView{layout: true, singleView: true}},
		{"Structured", varied, morpheme.ModeJSON, plain},
		{"Encoded", url.QueryEscape(varied), morpheme.ModeForm, islandView{}},
		{"Form", form, morpheme.ModeForm, islandView{preForkDerived: true, activeGrammars: doc.activeGrammars}},
		{"Unicode", strings.Repeat(east, 7), morpheme.ModeJSON, islandView{}},
		{"Escaped", strings.Repeat(`The \u0062ook \"notes\" and writing tools. `, 8), morpheme.ModeJSON, islandView{}},
		{"Mixed", strings.Repeat("name=Tea&size=Medium&active=true; ", 12), morpheme.ModeQuery, islandView{}},
	}
}

// Supply fresh track statistics for the exact field without involving HTTP framing.
func prepareIslandField(t testing.TB, tc islandExample, raw []byte) (*HTTPRegionWorkspace, httpParamRef, httpFieldMeta) {
	t.Helper()
	w := new(HTTPRegionWorkspace)
	w.engine = getRulesEngine()
	sc, err := w.engine.prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sc.Close() })
	w.embed.sc = sc
	w.frame.batch.rawSlices = [][]byte{raw}
	w.values.lazyRatios = true
	f := httpParamRef{loc: LocBody, name: "note", value: tc.text}
	m := httpFieldMeta{component: httpValueOnly, container: httpJSON}
	switch tc.mode {
	case morpheme.ModeQuery:
		f.loc = LocQuery
		m.container = httpOpaque
	case morpheme.ModeForm:
		m.container = httpForm
	}
	if _, err = w.engine.prog.ScanStream(raw, 0, ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, sc); err != nil {
		t.Fatal(err)
	}
	if sc.Stats.HasDecoded {
		m.layers = 1
	}
	return w, f, m
}

func TestIslandFieldProjectionInProduction(t *testing.T) {
	tc := islandExample{name: "Catalog", text: strings.Repeat("name=Tea&size=Medium&active=true; ", 12), mode: morpheme.ModeQuery}
	raw := []byte(tc.text)
	w, f, m := prepareIslandField(t, tc, raw)
	var work ragel.LexemeWork
	w.embed.islands.lexemeWork = &work
	w.resetPostC99Cache(0)
	var e islandDiagFieldEntry
	var v PVec2x
	x := w.observeIslandCore(0, f, &m, &w.embed.sc.Stats, &v, nil, &e)
	t.Logf("level=%d projection=%+v", e.level, work)
	if x == nil || work.UsedWords != 72 || work.UsedSpaces != 12 || work.UsedBytes != 336 || work.Rejected != 0 || work.UsedBytes != work.ProjectedBytes {
		t.Fatal("production did not consume the matching field projection")
	}
}

func TestIslandASCIIFieldProjection(t *testing.T) {
	var o islandObserver
	for _, tc := range syntheticIslandExamples() {
		raw := []byte(tc.text)
		var work ragel.LexemeWork
		o.lexemeWork = &work
		field := o.beginWords(raw, ragel.RunIndex{})
		got := igniteL1ASCII(raw, &field)
		if want := IgniteL1PureASCIIFast(raw); got != want {
			t.Fatalf("%s L1 changed: %x vs %x", tc.name, got, want)
		}
		view := tc.view
		view.words = &field
		x := o.readView(raw, tc.mode, view)
		var plain islandObserver
		y := plain.readView(raw, tc.mode, tc.view)
		if x.Status != y.Status || x.Ledger != y.Ledger || x.ProjectVector() != y.ProjectVector() || x.ProjectContentVector() != y.ProjectContentVector() ||
			!slices.Equal(x.PrimaryAtoms(), y.PrimaryAtoms()) || !slices.Equal(x.DerivedAtoms(), y.DerivedAtoms()) ||
			!slices.Equal(x.PrimaryBoundaries(), y.PrimaryBoundaries()) || !slices.Equal(x.DerivedBoundaries(), y.DerivedBoundaries()) {
			t.Fatalf("%s field outputs changed", tc.name)
		}
		if tc.name == "Short" && (work.UsedWords != 2 || work.UsedSpaces != 2 || work.UsedDecimals != 1 || work.UsedBytes != len(raw)) {
			t.Fatalf("partial projection %+v", work)
		}
		t.Logf("%s projection=%+v", tc.name, work)
	}
}
