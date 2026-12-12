package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"testing"
)

func TestCallbackDomainBoundary(t *testing.T) {
	e := getRulesEngine()
	sc, err := e.prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	for _, tc := range []struct {
		text string
		want bool
	}{
		{"coast.example", false},
		{"https://shop.example/q?name=on_toast.notice", false},
		{"https://east-CoaST.example/", false},
		{"http://post-oast.example", false},
		{"http://post_oast.example", false},
		{"https://abc.oast.example/", true},
		{"oast.example", true},
		{"https://abc.OAST.example/report", true},
		{"value=abc.oast.example", true},
		{"https://c.oastify.com", true},
		{"https://t%6fast.example/", false},
		{"abc%2eoast.example", true},
	} {
		if _, err := e.prog.ScanStream([]byte(tc.text), 0, ragel.StreamOptions{EnableInlineDecode: true}, sc); err != nil {
			t.Fatal(err)
		}
		chain := sc.TrackChainHits(ragel.TrackRaw, e.ids.ssrfInternal) > 0 || sc.Stats.HasDecoded && sc.TrackChainHits(ragel.TrackDecoded, e.ids.ssrfInternal) > 0
		v := EmbedPayload2xString(tc.text)
		if sc.HasFlag(e.flags.oastCanaryHost) != tc.want || sc.HasFlag(e.flags.highRiskSSRF) != tc.want || chain != tc.want || (v[Dim2xSubURLAuthorityRisk] > 0) != tc.want {
			t.Errorf("input %q callback=%v high=%v chain=%v authority=%v", tc.text, sc.HasFlag(e.flags.oastCanaryHost), sc.HasFlag(e.flags.highRiskSSRF), chain, v[Dim2xSubURLAuthorityRisk])
		}
	}
}
