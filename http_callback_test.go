package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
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

func TestPayloadIdentifierAndHostBoundaries(t *testing.T) {
	e := getRulesEngine()
	for _, prog := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		sc, err := prog.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		for _, tc := range []struct {
			input            string
			callback, global bool
		}{
			{"x.OaStIfY.com%2fpath", true, false},
			{"x.oastify.com.%252526x", true, false},
			{"x.oastify.com%25252eexample", false, false},
			{"x.oastify.com%2541", false, false},
			{"x.oastify.com%25", false, false},
			{"x.oastify.com%2", false, false},
			{"x.oastify.com%zz", false, false},
			{"oastify.com%23", false, false},
			{"x.oastify.com", true, false},
			{"x.oastify.company", false, false},
			{"recycler joiners my_lipsum cycler2", false, false},
			{"{{ cycler.next }}", false, true},
			{"Joiner", false, true},
			{"(lipsum)", false, true},
		} {
			if _, err := prog.ScanStream([]byte(tc.input), 0, ragel.StreamOptions{}, sc); err != nil {
				t.Fatal(err)
			}
			callback := sc.TrackHasFlag(ragel.TrackRaw, e.flags.callbackEndpoint)
			global := sc.TrackChainHits(ragel.TrackRaw, e.ids.sstiReflect) > 0
			if callback != tc.callback || global != tc.global {
				t.Errorf("%q callback=%v template=%v c99=%v", tc.input, callback, global, prog.HasC99Kernel())
			}
		}
	}
}
