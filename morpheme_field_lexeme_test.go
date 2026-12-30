//go:build minirehs_regions

package secvec

import (
	"slices"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
)

func fieldSpellingExamples() []islandExample {
	return []islandExample{
		{name: "short", mode: morpheme.ModeQuery, text: "Summer_catalog_2 page 8"},
		{name: "identifiers", mode: morpheme.ModeJSON, text: strings.Repeat("NewCollection2027 BlueSky winter_long_label monthly_publication 2026 ", 6)},
		{name: "document", mode: morpheme.ModeJSON, text: strings.Repeat("We scheduled the next library workshop for Thursday. ", 20)},
		{name: "record", mode: morpheme.ModeJSON, text: "[" + strings.TrimSuffix(strings.Repeat(`{"color":"blue","title":"Summer art gallery and library","size":256},`, 8), ",") + "]"},
		{name: "decimal", mode: morpheme.ModeForm, text: strings.Repeat("150.25 06 12000 2.1 104 125 45 65 2.5 1.00 ", 10)},
		{name: "encoded", mode: morpheme.ModeQuery, text: strings.Repeat("Summer%20Catalog%20Light_Blue%202027%20", 10)},
		{name: "unicode", mode: morpheme.ModeJSON, text: strings.Repeat("Tea_12 绿茶 春季 Greek_Κατάλογος ", 10)},
		{name: "partial", mode: morpheme.ModeJSON, text: `{"title":"Green Tea_12\u00`},
	}
}

// Compare both views and the retained evidence against activation with
// no shared word buffer. Only the local field input is synthetic.
func TestFieldSpellingProjection(t *testing.T) {
	for _, tc := range fieldSpellingExamples() {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(tc.text)
			withIslandTracks(t, tc, raw, ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, func(w *HTTPRegionWorkspace, f httpParamRef, m httpFieldMeta, out ragel.RegionOutput, st *ragel.StreamStats) {
				var work ragel.LexemeWork
				w.embed.islands.lexemeWork = &work
				var words morpheme.IdentifierField
				want := w.igniteIslandView(out, tc.mode, nil, nil, 0, f, &m, st, false)
				got := w.igniteIslandView(out, tc.mode, nil, &words, 0, f, &m, st, false)
				if got != want {
					t.Fatalf("activation %x, want %x", got, want)
				}
				a, b := morpheme.NewWorkspace(), morpheme.NewWorkspace()
				for _, lang := range []bool{false, true} {
					one, early := morpheme.SelectFieldViews(tc.mode, len(raw), st, false, lang)
					view := morpheme.FieldRequest{SingleView: one, PreForkDerived: early, ActiveGrammars: LampsToActiveGrammars(got, lang)}
					if !lang {
						view.EffectiveTrack = st
					}
					a.ReduceField(raw, tc.mode, view)
					view.Words = &words
					b.ReduceField(raw, tc.mode, view)
					if a.Status != b.Status || a.Ledger != b.Ledger ||
						!slices.Equal(a.PrimaryAtoms(), b.PrimaryAtoms()) || !slices.Equal(a.DerivedAtoms(), b.DerivedAtoms()) ||
						!slices.Equal(a.PrimaryBoundaries(), b.PrimaryBoundaries()) || !slices.Equal(a.DerivedBoundaries(), b.DerivedBoundaries()) ||
						!slices.Equal(a.PrimaryComposites(), b.PrimaryComposites()) || !slices.Equal(a.DerivedComposites(), b.DerivedComposites()) ||
						!slices.Equal(a.EffectiveIslands(), b.EffectiveIslands()) || !slices.Equal(a.EffectiveRelations(), b.EffectiveRelations()) ||
						!slices.Equal(a.EffectiveStatementCalls(), b.EffectiveStatementCalls()) || !slices.Equal(a.EffectiveLiteralBindings(), b.EffectiveLiteralBindings()) ||
						a.EffectiveFragments() != b.EffectiveFragments() || a.EffectiveLanguages() != b.EffectiveLanguages() ||
						a.ProjectVector() != b.ProjectVector() || a.ProjectContentVector() != b.ProjectContentVector() ||
						a.ProjectCoreVector() != b.ProjectCoreVector() || a.ProjectContentCoreVector() != b.ProjectContentCoreVector() {
						t.Fatalf("reduction changed with language observers %v", lang)
					}
				}
				if tc.name == "identifiers" && work.UsedWords == 0 {
					t.Fatal("no projected word reached the reducer")
				}
			})
		})
	}
}

// Input preparation and the initial protocol scan are outside the timer.
// Time one fresh activation plus its reduction, without diagnostic counters.
func BenchmarkFieldSpellingProjection(b *testing.B) {
	for _, tc := range fieldSpellingExamples() {
		b.Run(tc.name, func(b *testing.B) {
			raw := []byte(tc.text)
			withIslandTracks(b, tc, raw, ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, func(w *HTTPRegionWorkspace, f httpParamRef, m httpFieldMeta, out ragel.RegionOutput, st *ragel.StreamStats) {
				var words morpheme.IdentifierField
				one, early := morpheme.SelectFieldViews(tc.mode, len(raw), st, false, true)
				view := morpheme.FieldRequest{SingleView: one, PreForkDerived: early, EffectiveTrack: st, Words: &words}
				reducer := morpheme.NewWorkspace()
				run := func() {
					mask := w.igniteIslandView(out, tc.mode, nil, &words, 0, f, &m, st, false)
					view.ActiveGrammars = LampsToActiveGrammars(mask, true)
					reducer.ReduceField(raw, tc.mode, view)
				}
				run()
				b.ReportAllocs()
				b.SetBytes(int64(len(raw)))
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					run()
				}
			})
		})
	}
}
