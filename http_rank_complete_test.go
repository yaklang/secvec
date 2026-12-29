//go:build minirehs_regions

package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/featureplan"
	"github.com/yaklang/secvec/internal/fieldplan"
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
				w := HTTPRegionWorkspace{engine: e, effectPlan: compileHTTPFieldEffects(e), delaySpectrum: delay, deferRawSketch: delay, delayKeys: delay, collectGlobal: true, collectWindows: true}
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
				w.scanner, err = p.NewRegionScanner()
				if err != nil {
					t.Fatal(err)
				}
				defer w.scanner.Close()
				w.views.groups = make(map[httpGroup]httpGroupStats)
				w.budget.decodeBytes = defaultHTTPScreenDecodeBytes
				if err = w.top.Reset(ragel.RegionSelection{MinK: len(input), MaxK: len(input)}); err != nil {
					t.Fatal(err)
				}
				opt := ragel.StreamOptions{CollectMorphology: true, EnableSketch12: true, EnableInlineDecode: true, EnableSyntaxWindow: true}
				if !delay {
					opt.SkipSubMachines = 1 << e.subs.regionGrams
				}
				ref := e.acquireWorkspace()
				defer e.releaseWorkspace(ref)
				var want [3]PVec2x
				var sums [3]segmentSummary
				var values [3]HTTPValueVector
				for i, v := range input {
					b := []byte(v)
					if _, err := e.prog.ScanStream(b, 0, opt, ref.sc); err != nil {
						t.Fatal(err)
					}
					sp := SegmentSpan{End: len(b), Kind: SegKindPlain}
					ref.cv.syncFromStats(&ref.sc.Stats)
					sums[i], _ = e.chainInput(&ref.sc.Stats, ref.sc.Actions()).summarize(sp, 0, ref.docOuterJSON, ref.sc.Coordinates())
					projectScannedSegment(e, ref, len(b), b, sp, SensitivityBalanced, ref.sc.Stats.LexUnclosedQuote, ref.sc.Stats.LexBracketImb, &sums[i], &want[i])
					finalizeSingleSegmentGenre(&want[i], &sums[i], SensitivityBalanced)
					if !screen {
						v := &values[i]
						copy(v[:88], want[i][:88])
						v[DimValuePath+locationIndex(loc)] = 1
						st := &ref.sc.Stats
						v.structure(st, nil)
						if st.HasDecoded && st.NormLen > 0 {
							v.delta(st, ref.sc.Actions())
						}
					}
				}
				count := 0
				if err = w.scanner.BeginOptionsOutputs(0, opt, ragel.RegionLimits{}, func(o ragel.RegionOutput) {
					i := o.Index()
					w.rankOutput.summary.span.End = -1
					w.receiveField(o)
					if w.rankOutput.summary != sums[i] || w.embed.sc != nil {
						t.Fatalf("field %d did not settle from full facts, summary=%v", i, w.rankOutput.summary)
					}
					if !delay && w.rankOutput.value != want[i] {
						t.Fatalf("full vector %d", i)
					}
					count++
				}); err != nil {
					t.Fatal(err)
				}
				if w.sparseActive || !featureplan.Eager {
					if err = w.scanner.SelectEdges(wordEdges); err != nil {
						t.Fatal(err)
					}
				}
				if w.context.screen {
					if err = w.scanner.SelectShortLayout(fieldplan.ShortLayout()); err != nil {
						t.Fatal(err)
					}
				}
				for i, v := range input {
					w.views.fields = append(w.views.fields, httpFieldMeta{literal: screen && !tail && loc == LocBody, nameBinding: bindingReady, component: httpValueOnly})
					w.frame.batch.slots = append(w.frame.batch.slots, httpParamRef{loc: loc, name: "palette", value: strings.Repeat(".", len(v))})
					if ok, err := w.scanner.Push(i, []byte(v)); !ok || err != nil {
						t.Fatal(i, err)
					}
				}
				if _, err = w.scanner.Finish(); err != nil {
					t.Fatal(err)
				}
				if tail && (w.context.evidence.Index != 8 || w.context.islandOverflow) {
					t.Fatal("changed prior evidence or overflow")
				}
				ranks := w.top.Finish()
				if count != len(input) || len(ranks) != count || w.zeroSignalSkipped != 0 || len(w.frame.batch.rawSlices) != 0 {
					t.Fatal("incomplete ranking")
				}
				for _, sel := range ranks {
					v := w.prefixes[sel.Slot]
					if delay && sel.Slot < len(w.late) {
						w.late[sel.Slot].finish(&v)
					}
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
