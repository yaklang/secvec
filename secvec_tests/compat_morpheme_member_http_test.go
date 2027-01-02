//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"net/url"
	"reflect"
	"testing"

	"github.com/yaklang/secvec"
)

func TestMemberWriteFieldScope(t *testing.T) {
	e, err := secvec.NewExperimentalMorphemeEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	w := new(secvec.HTTPRegionWorkspace)
	defer w.Close()
	const field = "constructor[prototype][title]=green"
	const math = "𝐜𝐨𝐧𝐬𝐭𝐫𝐮𝐜𝐭𝐨𝐫['prototype'].title=blue"
	const wide = "ｃｏｎｓｔｒｕｃｔｏｒ．ｐｒｏｔｏｔｙｐｅ．ｔｉｔｌｅ＝３"
	const path = "view[__proto__][title]=red"
	for _, tc := range []struct {
		mode, value, span string
		decoded           bool
	}{
		{"query", "view=" + url.QueryEscape(field), url.QueryEscape(field), true},
		{"form", "info=" + url.QueryEscape(field), url.QueryEscape(field), true},
		{"json", `{"option":"` + field + `&x=2"}`, field, false},
		{"json", `{"option":"` + math + `"}`, math, true},
		{"json", `{"option":"` + wide + `"}`, wide, true},
		{"query", "view=" + url.QueryEscape(wide), url.QueryEscape(wide), true},
		{"json", `{"view":"` + path + `&a=one"}`, path, false},
	} {
		raw, err := secvec.FrameModeBytes(tc.mode, tc.value)
		if err != nil {
			t.Fatal(err)
		}
		_, sh, r, err := e.HTTPDet.ShadowResultWithCandidatesInto(raw, e.HTTPCfg, nil, w, secvec.HTTPInputComplete)
		if err != nil {
			t.Fatal(err)
		}
		_, prior, p, err := e.HTTPDet.ShadowResultInto(raw, e.HTTPCfg, nil, w, secvec.HTTPInputComplete)
		if err != nil || !reflect.DeepEqual(r.DetectionResult, p) || !reflect.DeepEqual(prior, sh) {
			t.Fatalf("candidate parity for %s", tc.mode)
		}
		i := bytes.Index(raw, []byte(tc.span))
		// An existing value alert only borrows a span. The contextual
		// restriction applies to observations sourced by this reducer.
		added := r.Attribution == string(secvec.HTTPAlertMorpheme)
		if !r.Alert || r.Review || !r.Coverage.Complete || sh.WouldBlock() || added && r.Uncertainty&secvec.RequiresFieldContext == 0 ||
			r.Family != secvec.ClassProtoPollution || !r.Evidence.Localized || i < 0 || r.Evidence.Start != i || r.Evidence.End != i+len(tc.span) || r.Evidence.Decoded != tc.decoded ||
			added && r.ShouldBlock(secvec.DetectionPolicy{Source: secvec.HTTPRequestRisk, AlertAt: .01, BlockAt: .02}) {
			t.Errorf("%s %q alert=%t review=%t family=%q source=%s evidence=%+v context=%d blocked=%t", tc.mode, tc.span, r.Alert, r.Review, r.Family, r.Attribution, r.Evidence, r.Uncertainty, sh.WouldBlock())
		}
	}
	for _, raw := range [][]byte{
		bulkRequest("application/json", `{"left":"constructor","right":"prototype.title=ok"}`),
		bulkRequest("application/json", `{"key":"constructor","value":"prototype"}`),
		bulkRequest("application/json", `{"view":"docs: constructor[prototype][title]=blue"}`),
		bulkRequest("text/plain", field),
		[]byte("GET / HTTP/1.1\r\nHost: site.test\r\nReferer: " + field + "\r\n\r\n"),
		[]byte("GET / HTTP/1.1\r\nHost: site.test\r\nUser-Agent: " + field + "\r\n\r\n"),
	} {
		r, _, _, err := e.TraceHTTPInto(raw, w)
		if err != nil || r.Family == secvec.ClassProtoPollution {
			t.Errorf("admitted other field %v %+v", err, r)
		}
	}
}

// The percent placeholder belongs to the scalar. A true transport
// error or fields in different locations cannot supply that proof.
func TestMemberPropertyList(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, e := secvec.DefaultHTTPDetector()
	if e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"query", "form", "http", "json"} {
		req, span := islandRequest(t, mode, palettePair)
		out, sh, r, e := d.ShadowResultInto(req, cfg, nil, w, secvec.HTTPInputComplete)
		if e != nil || !out.Alert || out.Incomplete || out.Review || out.Attribution.Source != secvec.HTTPAlertMorpheme || r.Family != secvec.ClassDeserialization || sh.WouldBlock() ||
			r.Uncertainty&secvec.RequiresFieldContext == 0 || !r.Evidence.Localized || r.Evidence.Start < 0 || r.Evidence.End > len(req) || r.Evidence.End <= r.Evidence.Start || !bytes.Equal(req[r.Evidence.Start:r.Evidence.End], span) {
			t.Errorf("mode %s alert=%v attribution=%s family=%s observed=%v err=%v", mode, out.Alert, out.Attribution.Source, r.Family, !sh.WouldBlock(), e)
		}
	}
	parts := bytes.Split([]byte(palettePair), []byte("&"))
	for _, request := range []string{
		"GET /?a=" + url.QueryEscape(string(parts[0])) + "&b=" + url.QueryEscape(string(parts[1])) + " HTTP/1.1\r\nHost: example.test\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: example.test\r\nAccept: " + palettePair + "\r\n\r\n",
		"GET /?a=" + url.QueryEscape(url.QueryEscape(palettePair)) + " HTTP/1.1\r\nHost: example.test\r\n\r\n",
	} {
		out, _, _, e := d.ShadowResultInto([]byte(request), cfg, nil, w, secvec.HTTPInputComplete)
		if e != nil || out.Attribution.Source == secvec.HTTPAlertMorpheme {
			t.Errorf("unexpected field ownership %#v %v", out.Attribution, e)
		}
	}
}
