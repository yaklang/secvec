//go:build minirehs_regions

package secvec

import (
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
)

type islandExample struct {
	name, text string
	mode       morpheme.InputMode
	view       morpheme.FieldRequest
}

func syntheticIslandExamples() []islandExample {
	const row = `{"product":"Green tea","warehouse":"North","quantity":24,"ready":true}`
	records := "[" + strings.Repeat(row+",", 5) + row + "]"
	const note = "Store receipt 21, spring collection, published on 12 May. "
	const east = "目录名称和展示颜色，春季绿茶与糕点。"
	varied := strings.Repeat("catalog.item(productId, quantity, price) = total; ", 8)
	plain := morpheme.FieldRequest{SingleView: true}
	doc := morpheme.FieldRequest{SingleView: true, ActiveGrammars: LampsToActiveGrammars(LampBit(LampJSONMembers), false)}
	form := url.QueryEscape(records)
	return []islandExample{
		{"Short", "Summer item 123", morpheme.ModeJSON, plain},
		{"Description", strings.Repeat(note, 7), morpheme.ModeJSON, plain},
		{"Names", strings.Repeat("lightBlueNotesOneTwoThreeFourFive00345 ", 10), morpheme.ModeJSON, plain},
		{"Record", records, morpheme.ModeJSON, doc},
		{"Layout", strings.Repeat("size: medium\ncolor: blue\n", 12), morpheme.ModeJSON, morpheme.FieldRequest{Layout: true, SingleView: true}},
		{"Structured", varied, morpheme.ModeJSON, plain},
		{"Encoded", url.QueryEscape(varied), morpheme.ModeForm, morpheme.FieldRequest{}},
		{"Form", form, morpheme.ModeForm, morpheme.FieldRequest{PreForkDerived: true, ActiveGrammars: doc.ActiveGrammars}},
		{"Unicode", strings.Repeat(east, 7), morpheme.ModeJSON, morpheme.FieldRequest{}},
		{"Escaped", strings.Repeat(`The \u0062ook \"notes\" and writing tools. `, 8), morpheme.ModeJSON, morpheme.FieldRequest{}},
		{"Mixed", strings.Repeat("name=Tea&size=Medium&active=true; ", 12), morpheme.ModeQuery, morpheme.FieldRequest{}},
	}
}

func withIslandTracks(t testing.TB, tc islandExample, raw []byte, opts ragel.StreamOptions, fn func(w *HTTPRegionWorkspace, f httpParamRef, m httpFieldMeta, out ragel.RegionOutput, st *ragel.StreamStats)) {
	t.Helper()
	w := new(HTTPRegionWorkspace)
	w.engine = getRulesEngine()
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
	rs, err := w.engine.prog.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	if err = rs.BeginOptionsOutputs(0, opts, ragel.RegionLimits{}, func(out ragel.RegionOutput) {
		var snap ragel.StreamStats
		st := out.Statistics().Read(&snap)
		if st.HasDecoded {
			m.layers = 1
		}
		w.embed.islands.regionScope.Begin(1)
		w.embed.islands.regionScope.Bind(0, raw)
		w.embed.islands.regionScope.Enter(out)
		defer w.embed.islands.regionScope.Clear()
		fn(w, f, m, out, st)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err = rs.Push(0, raw); err != nil {
		t.Fatal(err)
	}
	if _, err = rs.Finish(); err != nil {
		t.Fatal(err)
	}
}

func TestIslandFieldProjectionInProduction(t *testing.T) {
	tc := islandExample{name: "Catalog", text: strings.Repeat("name=Tea&size=Medium&active=true; ", 12), mode: morpheme.ModeQuery}
	raw := []byte(tc.text)
	withIslandTracks(t, tc, raw, ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, func(w *HTTPRegionWorkspace, f httpParamRef, m httpFieldMeta, out ragel.RegionOutput, st *ragel.StreamStats) {
		var work ragel.LexemeWork
		w.embed.islands.lexemeWork = &work
		w.resetPostC99Cache(0)
		var e islandDiagFieldEntry
		var v PVec2x
		x := w.observeIslandCore(0, f, &m, out, st, &v, nil, &e)
		t.Logf("level=%d projection=%+v", e.level, work)
		if x == nil || work.UsedWords != 72 || work.UsedSpaces != 12 || work.UsedBytes != 336 || work.Rejected != 0 || work.UsedBytes != work.ProjectedBytes {
			t.Fatal("production did not consume the matching field projection")
		}
	})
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
		view.Words = &field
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

func TestIslandFieldViewSources(t *testing.T) {
	for _, tc := range []islandExample{
		{name: "RawIndex", text: "Book_42  2LS Store-Front 24mm", mode: morpheme.ModeJSON},
		{name: "Normalized", text: "Product+Tea+Green%20Leaf+Package+%42ox", mode: morpheme.ModeForm},
		{name: "BorrowedForm", text: "item%20green+tea%2bpack", mode: morpheme.ModeForm},
		{name: "SymbolForm", text: "Item%20Green+Tea%2bPack", mode: morpheme.ModeForm},
		{name: "Symbols", text: "Green 茶馆 Spring Shelf", mode: morpheme.ModeQuery},
		{name: "Escaped", text: "Book \\u0041rea Label 24mm", mode: morpheme.ModeJSON},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(tc.text)
			withIslandTracks(t, tc, raw, ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true, CollectRawLayout: true, CollectDecodedLayout: true, ExtendedLayout: true}, func(w *HTTPRegionWorkspace, f httpParamRef, m httpFieldMeta, out ragel.RegionOutput, st *ragel.StreamStats) {
				o := &w.embed.islands
				var work ragel.LexemeWork
				o.lexemeWork = &work
				var field morpheme.IdentifierField
				var hits []IslandLampHit
				var diag *[]IslandLampHit
				if tc.name == "Symbols" || tc.name == "SymbolForm" {
					diag = &hits
				}
				got := w.igniteIslandView(out, raw, tc.mode, diag, &field, 0, f, &m, st, false)
				var first []IslandLampHit
				if diag != nil {
					diag = &first
				}
				want := w.igniteIslandView(out, raw, tc.mode, diag, nil, 0, f, &m, st, false)
				if got != want || !slices.Equal(hits, first) {
					t.Fatalf("different activation or source ranges %x vs %x", got, want)
				}
				view := morpheme.FieldRequest{PreForkDerived: tc.mode == morpheme.ModeForm}
				var control islandObserver
				plain := control.readView(raw, tc.mode, view)
				view.Words = &field
				shared := o.readView(raw, tc.mode, view)
				if shared.Status != plain.Status || shared.Ledger != plain.Ledger || !slices.Equal(shared.PrimaryAtoms(), plain.PrimaryAtoms()) ||
					!slices.Equal(shared.DerivedAtoms(), plain.DerivedAtoms()) || !slices.Equal(shared.PrimaryBoundaries(), plain.PrimaryBoundaries()) ||
					!slices.Equal(shared.DerivedBoundaries(), plain.DerivedBoundaries()) || shared.ProjectVector() != plain.ProjectVector() {
					t.Fatal("wire spelling or transport semantics changed")
				}
				t.Logf("%s %+v", tc.name, work)
				if work.UsedWords == 0 || work.Rejected != 0 {
					t.Fatalf("projection not consumed %+v", work)
				}
				switch tc.name {
				case "RawIndex":
					if work.IndexedBytes == 0 {
						t.Fatal("missing raw run index")
					}
				case "Normalized":
					if work.MappedWords != 5 || work.LogicalOnly != 1 || work.BorrowedFormUnits != 6 || work.UsedBytes != work.ProjectedBytes {
						t.Fatal("no literal/escaped distinction")
					}
				case "BorrowedForm":
					if work.BorrowedFormUnits != 3 {
						t.Fatalf("lost exact normalized form units %+v", work)
					}
				case "SymbolForm":
					if work.FormUnits != 3 || work.UsedFormUnits != 3 {
						t.Fatalf("lost symbol form units %+v", work)
					}
				case "Escaped":
					if work.LogicalOnly == 0 {
						t.Fatal("joined an escaped word")
					}
				}
			})
		})
	}
}

func TestIslandFormTransportSplits(t *testing.T) {
	for _, text := range []string{"item%20green+tea%2bpack", "item%20green+tea%2BPack", "size%3Dlarge%20box", "name%20%E8%8C%B6+leaf", "note%0D%0Anew+line%2"} {
		raw := []byte(text)
		tc := islandExample{name: "FormUnit", text: text, mode: morpheme.ModeForm}
		withIslandTracks(t, tc, raw, ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, func(w *HTTPRegionWorkspace, f httpParamRef, m httpFieldMeta, out ragel.RegionOutput, st *ragel.StreamStats) {
			for _, symbols := range []bool{false, true} {
				var hits []IslandLampHit
				var diag *[]IslandLampHit
				if symbols {
					diag = &hits
				}
				var p morpheme.IdentifierField
				var work ragel.LexemeWork
				w.embed.islands.lexemeWork = &work
				w.igniteIslandView(out, raw, tc.mode, diag, &p, 0, f, &m, st, false)
				a, b := morpheme.NewWorkspace(), morpheme.NewWorkspace()
				for _, fork := range []bool{false, true} {
					cfg := morpheme.DefaultConfig()
					cfg.Mode = tc.mode
					cfg.DeclaredOnly = true
					cfg.PreForkDerived = fork
					cfg.StopOnOverflow = true
					for i := 0; i <= len(raw); i++ {
						a.Reset(cfg)
						b.Reset(cfg)
						for _, part := range [][]byte{raw[:i], raw[i:]} {
							a.FeedChunk(part)
							b.FeedProjected(part, &p)
						}
						a.InsertTransportBoundary()
						b.InsertTransportBoundary()
						a.Finish()
						b.Finish()
						if a.Status != b.Status || a.Ledger != b.Ledger || a.ProjectVector() != b.ProjectVector() ||
							!slices.Equal(a.PrimaryAtoms(), b.PrimaryAtoms()) || !slices.Equal(a.PrimaryBoundaries(), b.PrimaryBoundaries()) ||
							!slices.Equal(a.DerivedAtoms(), b.DerivedAtoms()) || !slices.Equal(a.DerivedBoundaries(), b.DerivedBoundaries()) {
							t.Fatalf("form transport source changed for %q split %d symbols=%t pre-fork=%t", text, i, symbols, fork)
						}
					}
				}
				if work.Rejected != 0 {
					t.Fatalf("field binding failed %+v", work)
				}
			}
		})
	}
}

func TestPredicateReductionAlreadyIncludesDepth(t *testing.T) {
	for id := LampID(0); id < NumIslandLamps; id++ {
		m := LampBit(id)
		if !PredicateLampsMask.Has(id) {
			continue
		}
		for _, lang := range []bool{false, true} {
			if LampsToActiveGrammars(m, lang) != LampsToActiveGrammars(m|LampBit(LampBracketOverflow), lang) {
				t.Fatalf("predicate %s needs a separate depth activation", id)
			}
		}
	}
}
