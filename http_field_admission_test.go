//go:build minirehs_regions

package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/featureplan"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/vecplan"
)

// Independent raw action fixture. The receipt and coordinates survive
// destruction of the caller buffer and immediate reuse of the action lane.
func committedTestLayout(t *testing.T, p *ragel.Program, text string) (layoutReceipt, PVec2x) {
	t.Helper()
	sc, e := p.NewScratch()
	if e != nil {
		t.Fatal(e)
	}
	defer sc.Close()
	buf := []byte(text)
	opt := ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true}
	act := scanTestColumn(t, p, buf, opt, sc)
	var f coordinateFacts
	sum, _ := projectTestColumn(t, &f, act, SegmentSpan{End: len(buf), Kind: SegKindPlain}, SensitivityBalanced)
	st := act.Statistics()
	facts := ragel.FieldFacts{RawEnd: len(buf), Raw: ragel.ViewFacts{Bytes: len(buf), Mask: st.RawByteMask}}
	if st.HasDecoded {
		facts.Derived = ragel.ViewFacts{View: ragel.PercentView, Bytes: st.NormLen, Mask: st.NormByteMask}
	}
	clear(buf)
	scanTestColumn(t, p, []byte("unrelated"), opt, sc)
	v, full := f.project()
	if !full {
		t.Fatal("missing detached vector")
	}
	finalizeSingleSegmentGenre(&v, &sum, SensitivityBalanced)
	return recordLayout(&facts, true), v
}
func TestSparseIdentifierAdmissionWithoutInput(t *testing.T) {
	e := getRulesEngine()
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		w := new(HTTPRegionWorkspace)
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
		lastEnd := 0
		for i, r := range rows {
			d, v := committedTestLayout(t, p, r.data)
			m := httpFieldMeta{identifier: true, broken: r.damaged}
			d.choose(r.loc, &m, &v, true)
			w.views.fields = append(w.views.fields, m)
			if d.stage == fielddecision.FieldSettled {
				d.apply(&w.views.fields[i])
				w.totals.identifiers++
				w.zeroSignalSkipped++
			} else if d.stage == fielddecision.FieldInspect && !featureplan.Eager && r.loc != LocPath {
				w.views.fields[i].shape, w.views.fields[i].fit = d.shape, d.fit
				w.identifiers.offer(i, .01+.02*maxParamSlotAttack(&v), &v, ragel.SyntaxWindow{}, nil, nil)
				lastEnd = d.end
				w.totals.identifiers++
			} else {
				if rows[i].resolved || ranked(i) {
					t.Fatalf("identifier %d required raw fallback", i)
				}
				seen[i]++
			}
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
					if sel.prefix[DimCommentNullSignal] == 0 || lastEnd != len(rows[7].data) {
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

func TestWordProjectionIntactBoundaries(t *testing.T) {
	e := getRulesEngine()
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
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
		for i, c := range cases {
			m := httpFieldMeta{nameBinding: bindingRole(vecplan.BindingReady), truncated: c.damaged}
			if c.subscription {
				m.nameBinding |= bindingRole(vecplan.BindingType)
			}
			d, v := committedTestLayout(t, p, c.value)
			d.choose(c.loc, &m, &v, true)
			if d.stage == fielddecision.FieldSettled {
				d.apply(&m)
				continue
			}
			if cases[i].resolved {
				t.Fatalf("unexpected fallback at %d", i)
			}
			seen[i] = true
		}
		for i, c := range cases {
			if seen[i] == c.resolved {
				t.Fatal("wrong disposition", i)
			}
		}
	}
}
