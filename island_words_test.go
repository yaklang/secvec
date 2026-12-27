package secvec

import (
	"testing"

	"github.com/yaklang/secvec/morpheme"
)

func TestIslandLexemeClasses(t *testing.T) {
	for _, tc := range []struct {
		token string
		class uint8
		event bool
	}{
		{"query", ecGraphQLKw, false}, {"Query", ecWord, false},
		{"Object", ecProtoKw, false}, {"object", ecWord, false},
		{"Class", ecProtoKw, false}, {"sElecT", ecSQLStrongKw, false},
		{"ONFOCUS", ecShellHeadKw, true}, {"onfocus2", ecWord, false},
		{"one", ecWord, false}, {"select_image_001", ecWord, false},
		{"query_with_a_long_common_prefix", ecWord, false},
	} {
		s := islandWords.Start()
		for i := 0; i < len(tc.token); i++ {
			if !islandWords.Step(&s, tc.token[i]) {
				t.Fatal(tc.token)
			}
		}
		mask, h := islandWords.Result(s)
		end, m, h2 := islandWords.Prefix([]byte(tc.token + ".jpg"))
		class, event := islandActivation.WordClass(mask)
		if m != mask || h != h2 || end != len(tc.token) || class != tc.class || event != tc.event {
			t.Errorf("%s: class %d event %t length %d", tc.token, class, event, end)
		}
	}
}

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
		var hits []IslandLampHit
		mask := IgniteL1MicroDFA(raw, tc.mode, &hits)
		if mask != IgniteL1MicroDFA(raw, tc.mode, nil) {
			t.Fatalf("different decision with evidence for mode %v", tc.mode)
		}
		found := false
		for _, hit := range hits {
			if hit.LampID == LampHTMLMarkup {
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
		if IgniteL1MicroDFA([]byte("onfocus+name"), mode, nil)&LampBit(LampHTMLMarkup) != 0 {
			t.Fatalf("plus treated as form space in mode %v", mode)
		}
	}
}
