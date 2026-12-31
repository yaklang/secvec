package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// A negative dispatch proof is valid only on the view that supplied it.
// Compare against the full interpreters, including non-alert observations.
func TestResidentWitnessTerms(t *testing.T) {
	_, spec := declaredPayload()
	for _, portable := range []bool{false, true} {
		capture := contractColumn(t, portable)
		rawKnown, derivedKnown := false, false
		for _, tag := range []string{"classloader", "profile.cls", "City.lights", "GrandBlueMap", "GBMB", "0005", "ACED", "~", "2026-10-04", "a,c,d,e05", "runtime.", "Report 3.5", "&item#", "&#1234;", "%25E2", "\\u0041", "%41%61", "%C3%A9", "%E2%9C%93", "sample.xml", "%23alpha", "%25u1234"} {
			for _, k := range []int{0, 3, 33, 1024} {
				b := []byte(strings.Repeat("z", k) + tag)
				capture(b, func(a ragel.FlowActions, decoded []byte) {
					st, act := a.Statistics(), a.Results()
					for _, tr := range []ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
						view, mask, trim := b, st.RawByteMask, st.RawTrim
						if tr == ragel.TrackDecoded {
							if !st.HasDecoded || st.NormLen == 0 {
								continue
							}
							view, mask, trim = decoded, st.NormByteMask, st.NormTrim
						}
						n := len(view)
						terms := observedTerms(a.Literals(tr))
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
						if tr == ragel.TrackRaw && !terms.narrowing(&st) {
							if gm, ok := evaluateGhostNarrowing(st.Narrowing, false, true); ok || gm != (ghostBitsMatch{}) {
								t.Fatal("lost narrowing observation")
							}
						}
						absent := classicalExclusions(act, tr, &spec.flags)
						if !terms.classical(n, &trim, &mask, absent, st.URLEncBytes, act, tr, &spec.flags) {
							if cm, ok := contractWitness(t, a, tr, witnessTerms{source: terms.source}); ok || cm != (classicalInspectMatch{}) {
								t.Fatalf("lost classical observation at width %d track %v", n, tr)
							}
						}
					}
				})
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
