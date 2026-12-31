//go:build minirehs_regions

package secvec

import (
	"slices"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

type islandExample struct {
	name, text string
	mode       morpheme.InputMode
	view       morpheme.FieldRequest
}

// The declared reduction and the lexical subscription share one Minirehs
// region. Only committed products are passed to the test consumers.
func contractFieldPlan(t testing.TB) *morpheme.FieldPlan {
	t.Helper()
	plan, err := morpheme.CompileFieldPlan(islandIdentifiers, morpheme.ProductConditionalSyntax)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

type contractIsland struct {
	plan     *morpheme.FieldPlan
	mode     morpheme.InputMode
	facts    ragel.RegionFacts
	products ragel.RegionProducts
}

// Independent grammar checks request all three spellings. The production
// contract below uses the unmodified production declaration instead.
func withIslandTracks(t testing.TB, tc islandExample, raw []byte, opts ragel.StreamOptions, fn func(contractIsland, *ragel.StreamStats)) {
	t.Helper()
	b := ragel.NewBuilder()
	if err := vecplan.DeclareIslandViews(b, islandActivation, 1, 1, 1); err != nil {
		t.Fatal(err)
	}
	if err := b.ObservePercentMasks(viewPctFormUTF8, vecplan.FieldTransportLimit, documentTerms.ActiveMarkup); err != nil {
		t.Fatal(err)
	}
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	deliverIslandTracks(t, p, tc, raw, opts, fn)
}

func deliverIslandTracks(t testing.TB, prog *ragel.Program, tc islandExample, raw []byte, opts ragel.StreamOptions, fn func(contractIsland, *ragel.StreamStats)) {
	t.Helper()
	plan := contractFieldPlan(t)
	rs, err := prog.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	count := 0
	if err = rs.BeginOptionsOutputs(0, opts, ragel.RegionLimits{}, func(out ragel.RegionOutput) {
		count++
		st := *out.BorrowStats()
		fn(contractIsland{plan, tc.mode, out.Facts(), ragel.ProductsOf(out)}, &st)
	}); err != nil {
		t.Fatal(err)
	}
	if err = plan.SubscribeNext(rs, tc.mode, morpheme.ProductConditionalSyntax); err != nil {
		t.Fatal(err)
	}
	if ok, err := rs.Push(0, raw); err != nil || !ok {
		t.Fatalf("push=%v err=%v", ok, err)
	}
	if _, err = rs.Finish(); err != nil || count != 1 {
		t.Fatalf("deliveries=%d err=%v", count, err)
	}
}

func (c contractIsland) activation(t testing.TB, st *ragel.StreamStats, words *morpheme.IdentifierField, work *ragel.LexemeWork, hits *[]ragel.ActivationHit) LampMask {
	t.Helper()
	if hits == nil {
		track := ragel.TrackRaw
		if st.HasDecoded && (c.mode == morpheme.ModeQuery || c.mode == morpheme.ModeForm || c.mode == morpheme.ModeJSON) {
			track = ragel.TrackDecoded
		}
		if mask, ok := morpheme.ReadActivation(islandActivation, c.facts, track, words, work); ok {
			return LampMask(mask)
		}
	}
	mask, ok := morpheme.ReadSymbolActivation(islandActivation, c.facts, islandSymbolPlan(c.mode), words, work, hits)
	if !ok {
		t.Fatalf("no committed activation for mode %v", c.mode)
	}
	return LampMask(mask)
}

func TestIslandFieldProjectionInProduction(t *testing.T) {
	tc := islandExample{name: "Catalog", text: strings.Repeat("name=Tea&size=Medium&active=true; ", 12), mode: morpheme.ModeQuery}
	raw := []byte(tc.text)
	prog, _ := declaredPayload()
	deliverIslandTracks(t, prog, tc, raw, ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, func(c contractIsland, st *ragel.StreamStats) {
		var work ragel.LexemeWork
		var field morpheme.IdentifierField
		c.activation(t, st, &field, &work, nil)
		w := morpheme.NewWorkspace()
		if !c.plan.Capture(w, c.products, tc.mode, morpheme.FieldSelection{}, &work) {
			t.Fatal("missing committed grammar")
		}
		t.Logf("projection=%+v", work)
		if w.EffectiveTotalAtoms() == 0 || work.UsedWords != 72 || work.UsedSpaces != 12 || work.UsedBytes != 336 || work.Rejected != 0 || work.UsedBytes != work.ProjectedBytes {
			t.Fatal("production did not consume the matching field projection")
		}
	})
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
			withIslandTracks(t, tc, raw, ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true, CollectRawLayout: true, CollectDecodedLayout: true, ExtendedLayout: true}, func(c contractIsland, st *ragel.StreamStats) {
				var work ragel.LexemeWork
				var field morpheme.IdentifierField
				var hits []ragel.ActivationHit
				var diag *[]ragel.ActivationHit
				if tc.name == "Symbols" || tc.name == "SymbolForm" {
					diag = &hits
				}
				got := c.activation(t, st, &field, &work, diag)
				var first []ragel.ActivationHit
				if diag != nil {
					diag = &first
				}
				want := c.activation(t, st, nil, nil, diag)
				if got != want || !slices.Equal(hits, first) {
					t.Fatalf("different activation or source ranges %x vs %x", got, want)
				}
				view := morpheme.FieldRequest{PreForkDerived: tc.mode == morpheme.ModeForm}
				plain, shared := morpheme.NewWorkspace(), morpheme.NewWorkspace()
				plain.ReduceField(raw, tc.mode, view)
				view.Words = &field
				shared.ReduceField(raw, tc.mode, view)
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
		withIslandTracks(t, tc, raw, ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, func(c contractIsland, st *ragel.StreamStats) {
			for _, symbols := range []bool{false, true} {
				var hits []ragel.ActivationHit
				var diag *[]ragel.ActivationHit
				if symbols {
					diag = &hits
				}
				var p morpheme.IdentifierField
				var work ragel.LexemeWork
				c.activation(t, st, &p, &work, diag)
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
