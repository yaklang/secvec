//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/featureplan"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
	"testing"
)

func TestSparseIdentifierAdmissionWithoutInput(t *testing.T) {
	e := getRulesEngine()
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		w := &HTTPRegionWorkspace{engine: e, effectPlan: compileHTTPFieldEffects(e), sparseActive: true}
		var err error
		w.scanner, err = p.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer w.scanner.Close()
		w.context.screen = true
		w.budget.decodeBytes = defaultHTTPScreenDecodeBytes
		rows := []struct {
			data     string
			loc      ParamLocation
			damaged  bool
			resolved bool
		}{
			{"palette", LocQuery, false, true},
			{"palette", LocQuery, true, false},
			{"palette", LocBody, false, true},
			{"palette", LocPath, false, false},
			{"palette[swatch]", LocBody, false, false},
			{"palette%20name", LocQuery, false, false},
			{"palette", LocBody, false, true},
			{"shade#", LocQuery, false, false},
		}
		// The last name requires the general projection, including its trailing punctuation.
		ranked := func(i int) bool { return !featureplan.Eager && (i == 4 || i == 5 || i == 7) }
		w.identifiers.reset(ragel.RegionSelection{MinK: len(rows), MaxK: len(rows)})
		seen := make([]int, len(rows))
		plan := w.engine.valuePlan()
		if err = w.scanner.BeginOptionsOutputs(0, ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true}, ragel.RegionLimits{}, func(out ragel.RegionOutput) {
			i := out.Index()
			w.resetPostC99Cache(i)
			w.registerField(i)
			var d fieldProjectionDemand
			d.step = w.admitRegion(out)
			if d.step.Stage == fielddecision.FieldSettled {
				w.skipZeroSignalIdentifier(i, out.Width())
				return
			}
			if w.rankObserved(out, &d, plan, &w.embed.operators) {
				return
			}
			if rows[i].resolved || ranked(i) {
				t.Fatalf("identifier %d required raw fallback", i)
			}
			seen[i]++
		}); err != nil {
			t.Fatal(err)
		}
		_ = w.scanner.SelectEdges(wordEdges)
		_ = w.scanner.SelectShortLayout(fieldplan.ShortLayout())
		w.scanner.ReuseEqualRegions()
		for i, r := range rows {
			w.views.fields = append(w.views.fields, httpFieldMeta{identifier: true, broken: r.damaged})
			w.frame.batch.slots = append(w.frame.batch.slots, httpParamRef{loc: r.loc})
			if ok, err := w.scanner.Push(i, []byte(r.data)); err != nil || !ok {
				t.Fatal(i, err)
			}
		}
		if _, err = w.scanner.Finish(); err != nil {
			t.Fatal(err)
		}
		for i, r := range rows {
			if r.resolved {
				if w.views.fields[i].shape != DimAlphaIdentPurity+1 || w.views.fields[i].fit != 1 {
					t.Errorf("missing rank projection %d", i)
				}
			} else if ranked(i) {
				if seen[i] != 0 || w.views.fields[i].fit <= 0 {
					t.Fatalf("missing fact-only identifier %d", i)
				}
			} else if seen[i] != 1 {
				t.Errorf("unresolved field %d visited %d times", i, seen[i])
			}
		}
		want := 3
		if !featureplan.Eager {
			want += 3
			if len(w.identifiers.fields) != 3 {
				t.Fatal("full identifiers not ranked")
			}
			for i, sel := range w.identifiers.fields {
				if i == 2 {
					if sel.prefix[DimCommentNullSignal] == 0 || w.rankOutput.summary.span.End != len(rows[7].data) {
						t.Fatal("general identifier evidence lost")
					}
				}
				if sel.prefix[DimPayloadLenLog] == 0 || sel.prefix[DimShannonEntropy] == 0 || (sel.prefix[DimURLEncodeDensity] > 0) != (i == 1) {
					t.Errorf("unexpected retained identifier %d", i)
				}
			}
		}
		if w.totals.identifiers != want || w.zeroSignalSkipped != 3 {
			t.Fatal(w.totals.identifiers, w.zeroSignalSkipped)
		}
	}
}

func TestFieldLeadsAreLocalToTrack(t *testing.T) {
	e := getRulesEngine()
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		for _, text := range []string{"BAh0", "baH0", "PK", "PCa", "aC:Ed", "AC-ed", "aaCed", "aCed", "eyJX", "EYJX", "%65yJX", "text", "_wEX", "%50DX"} {
			raw := []byte(text)
			if _, err = p.ScanStream(raw, 0, ragel.StreamOptions{EnableInlineDecode: true}, sc); err != nil {
				t.Fatal(err)
			}
			for _, tr := range []ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
				v := raw
				if tr == ragel.TrackDecoded {
					if !sc.Stats.HasDecoded {
						continue
					}
					v = sc.NormBytes()
				}
				b, known := sc.ProjectLiterals(tr, len(v)).Anchors(fieldplan.Leads())
				if !known || (len(v) >= 4 && b&fieldplan.LeadSerial != 0) != hasMagicB64OrSerLead(v) ||
					(len(v) >= 3 && b&fieldplan.LeadTransfer != 0) != hasCaseSensitiveB64Magic(v) ||
					(b&fieldplan.LeadEnvelope != 0) != (len(v) >= 3 && string(v[:3]) == "eyJ") ||
					(b&fieldplan.LeadObjectStream != 0) != hasACEDPrefix(v) {
					t.Errorf("%q track %v flags %x, known %t", text, tr, b, known)
				}
			}
		}
	}
}

func TestWordProjectionIntactBoundaries(t *testing.T) {
	e := getRulesEngine()
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		w := &HTTPRegionWorkspace{engine: e, effectPlan: compileHTTPFieldEffects(e), sparseActive: true}
		var err error
		w.scanner, err = p.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer w.scanner.Close()
		w.views.groups = make(map[httpGroup]httpGroupStats)
		w.context.screen = true
		w.budget.decodeBytes = defaultHTTPScreenDecodeBytes
		cases := []struct {
			value                           string
			loc                             ParamLocation
			damaged, subscription, resolved bool
		}{
			{"daily.021", LocBody, false, false, true},
			{"daily.021", LocQuery, true, false, false},
			{"daily.021", LocQuery, false, false, true},
			{"green.14", LocBody, false, true, false},
			{"green.14", LocBody, false, false, true},
		}
		seen := make([]bool, len(cases))
		if err := w.scanner.BeginOptionsOutputs(0, ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true}, ragel.RegionLimits{}, func(out ragel.RegionOutput) {
			i := out.Index()
			w.resetPostC99Cache(i)
			w.registerField(i)
			var d fieldProjectionDemand
			d.step = w.admitRegion(out)
			if d.step.Stage == fielddecision.FieldInspect && w.admitWord(out, &d) {
				w.commitSparseOutput(out, d.shape, d.fit)
				return
			}
			if cases[i].resolved {
				t.Fatalf("unexpected fallback at %d", i)
			}
			seen[i] = true
		}); err != nil {
			t.Fatal(err)
		}
		_ = w.scanner.SelectEdges(wordEdges)
		_ = w.scanner.SelectShortLayout(fieldplan.ShortLayout())
		w.scanner.ReuseEqualRegions()
		for i, c := range cases {
			m := httpFieldMeta{nameBinding: bindingReady, truncated: c.damaged}
			if c.subscription {
				m.nameBinding |= bindingType
			}
			w.views.fields = append(w.views.fields, m)
			w.frame.batch.slots = append(w.frame.batch.slots, httpParamRef{loc: c.loc, name: "display", value: c.value})
			if _, err := w.scanner.Push(i, []byte(c.value)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := w.scanner.Finish(); err != nil {
			t.Fatal(err)
		}
		for i, c := range cases {
			if seen[i] == c.resolved {
				t.Fatal("wrong disposition", i)
			}
		}
	}
}
