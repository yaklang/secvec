package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec"
)

func TestIslandTransportProjection(t *testing.T) {
	// A decoded separator can be included in evidence without being lost
	// to lookahead. Offsets must be measured on the original field.
	for _, tc := range []struct {
		mode morpheme.InputMode
		text string
	}{
		{morpheme.ModeForm, "onfocus+"},
		{morpheme.ModeQuery, "on%66ocus%3D"},
		{morpheme.ModeJSON, "onfo\\u0063us\\u003d"},
		{morpheme.ModePayload, "ｏｎfo\u200Dcus%3D"},
		{morpheme.ModeHTTPField, "onfocus="},
	} {
		raw := []byte("  " + tc.text + "name")
		var hits []secvec.IslandLampHit
		mask := secvec.IgniteL1MicroDFA(raw, tc.mode, &hits)
		if mask != secvec.IgniteL1MicroDFA(raw, tc.mode, nil) {
			t.Fatalf("different decision with evidence for mode %v", tc.mode)
		}
		found := false
		for _, hit := range hits {
			if hit.LampID == secvec.LampHTMLMarkup {
				found = true
				if hit.WireSpan != [2]int{2, 2 + len(tc.text)} {
					t.Fatalf("%q: %v", tc.text, hit.WireSpan)
				}
			}
		}
		if !found {
			t.Fatalf("missing evidence in mode %v", tc.mode)
		}
	}
	for _, mode := range []morpheme.InputMode{morpheme.ModeJSON, morpheme.ModeHTTPField, morpheme.ModePayload} {
		if secvec.IgniteL1MicroDFA([]byte("onfocus+name"), mode, nil)&secvec.LampBit(secvec.LampHTMLMarkup) != 0 {
			t.Fatalf("plus treated as form space in mode %v", mode)
		}
	}
}
