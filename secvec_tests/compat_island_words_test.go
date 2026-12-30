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

func TestIslandLexemeClasses(t *testing.T) {
	lex := secvec.CompileIslandLexicon()
	words := lex.Identifiers.Lexemes()
	for _, tc := range []struct {
		token string
		class uint8
		event bool
	}{
		{"query", lex.GraphQL, false}, {"Query", lex.Word, false},
		{"Object", lex.Prototype, false}, {"object", lex.Word, false},
		{"Class", lex.Prototype, false}, {"sElecT", lex.SQLStrong, false},
		{"ONFOCUS", lex.ShellHead, true}, {"onfocus2", lex.Word, false},
		{"one", lex.Word, false}, {"select_image_001", lex.Word, false},
		{"query_with_a_long_common_prefix", lex.Word, false},
	} {
		s := words.Start()
		for i := 0; i < len(tc.token); i++ {
			if !words.Step(&s, tc.token[i]) {
				t.Fatal(tc.token)
			}
		}
		mask, h := words.Result(s)
		end, m, h2 := words.Prefix([]byte(tc.token + ".jpg"))
		class, event := lex.Activation.WordClass(mask)
		if m != mask || h != h2 || end != len(tc.token) || class != tc.class || event != tc.event {
			t.Errorf("%s: class %d event %t length %d", tc.token, class, event, end)
		}
	}
}
