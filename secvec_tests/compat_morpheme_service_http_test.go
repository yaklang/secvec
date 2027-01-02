//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"net/url"
	"reflect"
	"testing"

	"github.com/yaklang/secvec"
)

func TestMorphemeServiceScope(t *testing.T) {
	e, err := secvec.NewExperimentalMorphemeEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	w := new(secvec.HTTPRegionWorkspace)
	defer w.Close()
	const value = "dict://192.0.2.12:8181/catalog"
	encoded := url.QueryEscape(value)
	for _, tc := range []struct{ mode, body, span string }{
		{"json", `{"resource":"` + value + `"}`, value},
		{"query", "resource=" + encoded, encoded},
		{"form", "resource=" + encoded, encoded},
		{"http", string(bulkRequest("text/plain", value)), value},
	} {
		b, err := secvec.FrameModeBytes(tc.mode, tc.body)
		if err != nil {
			t.Fatal(err)
		}
		_, shadow, r, err := e.HTTPDet.ShadowResultWithCandidatesInto(b, e.HTTPCfg, nil, w, secvec.HTTPInputComplete)
		if err != nil {
			t.Fatal(err)
		}
		_, plainShadow, plain, err := e.HTTPDet.ShadowResultInto(b, e.HTTPCfg, nil, w, secvec.HTTPInputComplete)
		if err != nil || !reflect.DeepEqual(plain, r.DetectionResult) || !reflect.DeepEqual(plainShadow, shadow) {
			t.Errorf("%s candidate parity: %v", tc.mode, err)
		}
		i := bytes.Index(b, []byte(tc.span))
		if !r.Alert || r.Review || !r.Coverage.Complete || r.Family != secvec.ClassSSRF || !r.Evidence.Localized || r.Evidence.Start != i || r.Evidence.End != i+len(tc.span) ||
			r.Evidence.Decoded != (tc.span == encoded) || shadow.WouldBlock() || len(r.Candidates) == 0 || r.Candidates[0].Family != secvec.ClassSSRF {
			t.Errorf("%s: alert=%t review=%t family=%q evidence=%+v candidates=%d block=%t", tc.mode, r.Alert, r.Review, r.Family, r.Evidence, len(r.Candidates), shadow.WouldBlock())
		}
		if r.Attribution == string(secvec.HTTPAlertMorpheme) && (r.Uncertainty&secvec.RequiresFieldContext == 0 || r.ShouldBlock(secvec.DetectionPolicy{Source: secvec.HTTPRequestRisk, AlertAt: .01, BlockAt: .02})) {
			t.Errorf("%s missing field context", tc.mode)
		}
	}
	for _, b := range [][]byte{
		bulkRequest("text/plain", "dict://192.0.2.12:2628/catalog"),
		bulkRequest("text/plain", "dict://192.0.2.12:8181/"),
		bulkRequest("text/plain", "dict://docs.example.test:8181/catalog"),
		bulkRequest("text/plain", "docs "+value),
		bulkRequest("text/markdown", value),
		bulkRequest("application/json", `{"a":"dict://192.0.2.12","b":":8181/catalog"}`),
		bulkRequest("application/json", `{"a":"`+value+`","a":"edit"}`),
		[]byte("GET / HTTP/1.1\r\nHost: example.test\r\nReferer: " + value + "\r\n\r\n"),
		[]byte("GET / HTTP/1.1\r\nHost: example.test\r\nUser-Agent: " + value + "\r\n\r\n"),
	} {
		r, sh, _, err := e.TraceHTTPInto(b, w)
		if err != nil || r.Attribution == string(secvec.HTTPAlertMorpheme) && r.Family == secvec.ClassSSRF || sh.WouldBlock() {
			t.Errorf("unexpected service observation %q: %v %s (%v)", b, r.Alert, r.Family, err)
		}
	}
}
