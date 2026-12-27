package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// A negative dispatch proof is valid only on the view that supplied it.
// Compare against the full interpreters, including non-alert observations.
func TestResidentWitnessTerms(t *testing.T) {
	e := getRulesEngine()
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		rawKnown, derivedKnown := false, false
		for _, tag := range []string{"classloader", "profile.cls", "City.lights", "GrandBlueMap", "GBMB", "0005", "ACED", "~", "2026-10-04", "a,c,d,e05", "runtime.", "Report 3.5", "&item#", "&#1234;", "%25E2", "\\u0041", "%41%61", "%C3%A9", "%E2%9C%93", "sample.xml", "%23alpha", "%25u1234"} {
			for _, k := range []int{0, 3, 33, 1024} {
				b := []byte(strings.Repeat("z", k) + tag)
				opt := summaryStreamOptions(e, len(b))
				opt.EnableInlineDecode = true
				if _, err = p.ScanStream(b, 0, opt, sc); err != nil {
					t.Fatal(err)
				}
				st := &sc.Stats
				for _, tr := range []ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
					view, mask, trim := b, st.RawByteMask, st.RawTrim
					if tr == ragel.TrackDecoded {
						if !st.HasDecoded || st.NormLen == 0 {
							continue
						}
						view, mask, trim = sc.NormBytes(), st.NormByteMask, st.NormTrim
					}
					n := len(view)
					terms := observedTerms(sc.ProjectLiterals(tr, n))
					if terms.bound {
						if tr == ragel.TrackRaw {
							rawKnown = true
						} else {
							derivedKnown = true
						}
						want, _ := projectionDocumentTerms.Matches(view)
						if terms.bits != want {
							t.Fatalf("width %d track %v terms %x want %x", n, tr, terms.bits, want)
						}
					}
					if tr == ragel.TrackRaw && !terms.narrowing(st) {
						if gm, ok := inspectGhostBitsWithStats(view, false, true, st); ok || gm != (ghostBitsMatch{}) {
							t.Fatal("lost narrowing observation")
						}
					}
					absent := classicalExclusions(sc.Actions(), tr, &e.flags)
					if !terms.classical(n, &trim, &mask, absent) {
						if cm, ok := trackLiterals(sc, tr, n).classicalField(view, mask, true, absent); ok || cm != (classicalInspectMatch{}) {
							t.Fatalf("lost classical observation at width %d track %v", n, tr)
						}
					}
				}
			}
		}
		if !rawKnown || !derivedKnown {
			t.Fatalf("no complete track projection raw=%t decoded=%t", rawKnown, derivedKnown)
		}
	}
	if !(witnessTerms{}).possible(projectionEscapeLead) {
		t.Fatal("unbound observation used as absence")
	}
}
