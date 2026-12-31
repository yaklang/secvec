//go:build minirehs_regions

package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/featureplan"
)

// Both sides below use the same vector definition. Only the standalone
// reference may see the source. The receiver has no live visitor.
func TestFullRankWithoutSource(t *testing.T) {
	if featureplan.Eager {
		t.Skip("requires the demand-driven plan")
	}
	for _, screen := range []bool{false, true} {
		testFullRankWithoutSource(t, screen, false)
	}
}

func TestFullRankBodyTailWithoutSource(t *testing.T) {
	if featureplan.Eager {
		t.Skip("requires the demand-driven plan")
	}
	testFullRankWithoutSource(t, true, true)
}
func testFullRankWithoutSource(t *testing.T, screen, tail bool) {
	t.Helper()
	e := getRulesEngine()
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		for _, delay := range []bool{false, true} {
			for _, loc := range []ParamLocation{LocCookie, LocBody} {
				input := []string{"shade#", "indigo#", "spring%23"}
				w := HTTPRegionWorkspace{engine: e, collectGlobal: true, collectWindows: true}
				w.values.active = true
				if screen {
					input[2] = "spring#"
					if tail {
						input[1] = "indigoshadeindigoshade#"
						w.context.evidence = HTTPBehaviorEvidence{Kind: HTTPBehaviorActiveMarkup, Index: 8, Location: LocHeader}
					}
					w.context.screen = true
					w.context.active = true
					w.values.active, w.values.filtering, w.values.lazyRatios = true, true, true
				}
				var err error
				w.views.groups = make(map[httpGroup]httpGroupStats)
				w.budget.decodeBytes = defaultHTTPScreenDecodeBytes
				if err = w.top.Reset(ragel.RegionSelection{MinK: len(input), MaxK: len(input)}); err != nil {
					t.Fatal(err)
				}
				opt := ragel.StreamOptions{CollectMorphology: true, EnableSketch12: true, EnableInlineDecode: true, EnableSyntaxWindow: true}
				if !delay {
					opt.SkipSubMachines = 1 << e.subs.regionGrams
				}
				ref, err := e.prog.NewScratch()
				if err != nil {
					t.Fatal(err)
				}
				defer ref.Close()
				var want [3]PVec2x
				var sums [3]segmentSummary
				var values [3]HTTPValueVector
				for i, v := range input {
					b := []byte(v)
					column := scanTestColumn(t, e.prog, b, opt, ref)
					sp := SegmentSpan{End: len(b), Kind: SegKindPlain}
					sums[i], want[i] = projectTestColumn(t, nil, column, sp, SensitivityBalanced)
					finalizeSingleSegmentGenre(&want[i], &sums[i], SensitivityBalanced)
					if !screen {
						v := &values[i]
						copy(v[:88], want[i][:88])
						v[DimValuePath+locationIndex(loc)] = 1
						st := &ref.Stats
						var measures valueMeasures
						measures.raw(st)
						measures.structure(v, nil)
						if st.HasDecoded && st.NormLen > 0 {
							v.delta(st, ref.Actions())
						}
					}
				}
				count := 0
				testRankedFacts(t, p, &w, input, opt, delay, func(i int) ParamLocation { return loc }, func(i int, c *coordinateFacts, sum segmentSummary) {
					if sum != sums[i] || c.summary.span.End != len(input[i]) || w.emitReq != nil {
						t.Fatalf("field %d did not settle from full facts, summary=%v", i, sum)
					}
					if !delay {
						got, ok := c.project()
						finalizeSingleSegmentGenre(&got, &sum, SensitivityBalanced)
						if !ok || got != want[i] {
							t.Fatalf("full vector %d", i)
						}
					}
					count++
				})
				if tail && (w.context.evidence.Index != 8 || w.context.islandOverflow) {
					t.Fatal("changed prior evidence or overflow")
				}
				ranks := w.top.Finish()
				if count != len(input) || len(ranks) != count || w.zeroSignalSkipped != 0 || len(w.frame.batch.rawSlices) != 0 {
					t.Fatal("incomplete ranking")
				}
				for _, sel := range ranks {
					v := w.prefixes[sel.Slot]

					expected := &want[sel.Index]
					if !screen && w.values.slots[sel.Slot].vector != values[sel.Index] {
						t.Fatalf("independent value coordinates %d", sel.Index)
					}
					if sel.Score != httpRegionScore(expected, maxParamSlotAttack(expected)) || v != [88]float32(expected[:88]) {
						t.Fatalf("retained field %d score or prefix", sel.Index)
					}
				}
			}
		}
	}
}

// If delay is set the projector runs only after every column was
// overwritten. All comparisons and the heap use committed facts only.
func testRankedFacts(t *testing.T, p *ragel.Program, w *HTTPRegionWorkspace, input []string, opts ragel.StreamOptions, delay bool, location func(int) ParamLocation, verify func(int, *coordinateFacts, segmentSummary)) {
	t.Helper()
	sc, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	type delivery struct {
		coordinates coordinateFacts
		summary     segmentSummary
		measures    valueObservations
		window      ragel.SyntaxWindow
	}
	items := make([]delivery, len(input))
	submit := func(i int) {
		d := &items[i]
		if verify != nil {
			verify(i, &d.coordinates, d.summary)
		}
		v, complete := d.coordinates.project()
		if !complete {
			t.Fatalf("unavailable field %d", i)
		}
		sum := d.summary
		finalizeSingleSegmentGenre(&v, &sum, SensitivityBalanced)
		loc := location(i)
		risk := maxParamSlotAttack(&v)
		score := rankFieldPrefix(w.ranker, &v, httpRegionScore(&v, risk), nil, nil)
		w.values.column = d.measures
		w.commitRank(i, loc, &w.views.fields[i], &v, d.window, score, risk)
	}
	for i, text := range input {
		d := &items[i]
		buf := []byte(text)
		a := scanTestColumn(t, p, buf, opts, sc)
		d.summary, _ = projectTestColumn(t, &d.coordinates, a, SegmentSpan{End: len(buf), Kind: SegKindPlain}, SensitivityBalanced)
		d.measures.capture(a, true)
		d.window = sc.Stats.SyntaxWindow
		clear(buf)
		w.views.fields = append(w.views.fields, httpFieldMeta{rawWidth: len(text), component: httpValueOnly})
		w.frame.batch.slots = append(w.frame.batch.slots, httpParamRef{loc: location(i), name: "palette", value: strings.Repeat(".", len(text))})
		if !delay {
			submit(i)
		}
	}
	if delay {
		scanTestColumn(t, p, []byte("unrelated"), opts, sc)
		for i := range items {
			submit(i)
		}
	}
}
