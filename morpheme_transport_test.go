//go:build minirehs_regions

package secvec

import (
	"net/url"
	"testing"

	"github.com/yaklang/secvec/morpheme"
)

func TestMorphemeDeclaredExplanationScope(t *testing.T) {
	var o islandObserver
	const header = "<?xml version='1.0'?>"
	const external = "<!ENTITY banner SYSTEM 'banner.txt'>"
	for _, tc := range []struct {
		body string
		want bool
	}{
		{header + "<!DOCTYPE report [" + external + "]><report/>", true},
		{header + "<!DOCTYPE report><report/>", false},
		{header + "<!DOCTYPE report [<!ENTITY banner 'local'>]><report/>", false},
		{"<!DOCTYPE html><html><body>Hi</body></html>", false},
		{"<title>name</title>", false},
	} {
		s := url.QueryEscape(tc.body)
		w := o.read([]byte(s), morpheme.ModeQuery)
		var d islandDecision
		if ok := bindEntityDeclaration(w, &d); ok != tc.want || ok && (!d.decoded || d.recover || s[d.start:d.end] != url.QueryEscape(external)) {
			t.Errorf("scope %q: %+v", tc.body, d)
		}
	}
	for _, tc := range []struct {
		s    string
		want byte
	}{
		{`{"$name":"v"}`, '$'}, {`{"name":"$v"}`, 0}, {`{"$ name":"v"}`, 0}, {`{"prefix$name":2}`, 0},
	} {
		s := url.QueryEscape(tc.s)
		w := o.read([]byte(s), morpheme.ModeForm)
		if v := w.QuotedNameSigil(uint32(len(url.QueryEscape("{")))); v != tc.want {
			t.Errorf("%q sigil %d want %d", tc.s, v, tc.want)
		}
	}
}
func TestMorphemeAttributeMarkerNeedsUse(t *testing.T) {
	var o islandObserver
	var v PVec2x
	v[DimPrimXSSTagDOM], v[DimPrimXSSEventProto] = 1, 1
	for _, s := range []string{"<div data-onload=\"open\">text</div>", "<body onload=welcome>", "<a title=\"open()\">item</a>"} {
		w := o.read([]byte(url.QueryEscape(s)), morpheme.ModeForm)
		for _, g := range w.EffectiveIslands() {
			h := g.Head
			if activeMarkupSpan(w, &v, islandDecision{start: h.RawStart, end: h.RawEnd}) {
				t.Errorf("unexpected call on metadata %q", s)
			}
		}
	}
}

func TestMorphemeControlHypothesisIsolation(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ mode, input string }{
		{"query", "x=6%85OR%859=9--"},
		{"form", "x=6%85OR%859=9--"},
		{"json", `{"x":"6%85OR%859=9--"}`},
	} {
		raw, e := FrameModeBytes(tc.mode, tc.input)
		if e != nil {
			t.Fatal(e)
		}
		r, sh, z, e := d.ShadowResultInto(raw, cfg, nil, w, HTTPInputComplete)
		if e != nil || !r.Alert || r.Incomplete || sh.WouldBlock() || z.Family != ClassSQLi || !z.Evidence.Localized ||
			r.Attribution.Source == HTTPAlertMorpheme && (z.Uncertainty&RequiresFieldContext == 0 || !z.Evidence.Decoded || string(raw[z.Evidence.Start:z.Evidence.End]) != "6%85OR%859=9") {
			t.Errorf("%s: %+v shadow=%+v err=%v", tc.mode, z, sh, e)
		}
	}
	for _, s := range []string{`{"x":"6%85OR","y":"%859=9--"}`, `{"x":"6%85OR%859=9"}`, `{"x":"6%FFOR%FF9=9--"}`, `{"x":"42%20down%203%20months"}`, `{"x":"6%85OR%859=9--tail"}`} {
		b, e := FrameModeBytes("json", s)
		if e != nil {
			t.Fatal(e)
		}
		r, _, _, e := d.ShadowResultInto(b, cfg, nil, w, HTTPInputComplete)
		if e != nil || r.Attribution.Source == HTTPAlertMorpheme {
			t.Errorf("%s: %v %v", s, r.Attribution, e)
		}
	}
}
