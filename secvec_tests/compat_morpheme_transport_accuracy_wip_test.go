//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/secvec"
	"testing"
)

func TestMorphemeControlHypothesisIsolation(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ mode, input string }{
		{"query", "x=6%85OR%859=9--"},
		{"form", "x=6%85OR%859=9--"},
		{"json", `{"x":"6%85OR%859=9--"}`},
	} {
		raw, e := secvec.FrameModeBytes(tc.mode, tc.input)
		if e != nil {
			t.Fatal(e)
		}
		r, sh, z, e := d.ShadowResultInto(raw, cfg, nil, w, secvec.HTTPInputComplete)
		if e != nil || !r.Alert || r.Incomplete || sh.WouldBlock() || z.Family != secvec.ClassSQLi || !z.Evidence.Localized ||
			r.Attribution.Source == secvec.HTTPAlertMorpheme && (z.Uncertainty&secvec.RequiresFieldContext == 0 || !z.Evidence.Decoded || string(raw[z.Evidence.Start:z.Evidence.End]) != "6%85OR%859=9") {
			t.Errorf("%s: %+v shadow=%+v err=%v", tc.mode, z, sh, e)
		}
	}
	for _, s := range []string{`{"x":"6%85OR","y":"%859=9--"}`, `{"x":"6%85OR%859=9"}`, `{"x":"6%FFOR%FF9=9--"}`, `{"x":"42%20down%203%20months"}`, `{"x":"6%85OR%859=9--tail"}`} {
		b, e := secvec.FrameModeBytes("json", s)
		if e != nil {
			t.Fatal(e)
		}
		r, _, _, e := d.ShadowResultInto(b, cfg, nil, w, secvec.HTTPInputComplete)
		if e != nil || r.Attribution.Source == secvec.HTTPAlertMorpheme {
			t.Errorf("%s: %v %v", s, r.Attribution, e)
		}
	}
}
