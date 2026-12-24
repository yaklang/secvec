//go:build minirehs_regions

package secvec

import (
	"bytes"
	"net/url"
	"reflect"
	"testing"
)

func TestMorphemeServiceScope(t *testing.T) {
	e, err := NewExperimentalMorphemeEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	w := new(HTTPRegionWorkspace)
	defer w.Close()
	const value = "dict://192.0.2.12:8181/catalog"
	encoded := url.QueryEscape(value)
	for _, tc := range []struct{ mode, body, span string }{
		{"json", `{"resource":"` + value + `"}`, value},
		{"query", "resource=" + encoded, encoded},
		{"form", "resource=" + encoded, encoded},
		{"http", string(bulkRequest("text/plain", value)), value},
	} {
		b, err := FrameModeBytes(tc.mode, tc.body)
		if err != nil {
			t.Fatal(err)
		}
		_, shadow, r, err := e.HTTPDet.ShadowResultWithCandidatesInto(b, e.HTTPCfg, nil, w, HTTPInputComplete)
		if err != nil {
			t.Fatal(err)
		}
		_, plainShadow, plain, err := e.HTTPDet.ShadowResultInto(b, e.HTTPCfg, nil, w, HTTPInputComplete)
		if err != nil || !reflect.DeepEqual(plain, r.DetectionResult) || !reflect.DeepEqual(plainShadow, shadow) {
			t.Errorf("%s candidate parity: %v", tc.mode, err)
		}
		i := bytes.Index(b, []byte(tc.span))
		if !r.Alert || r.Review || !r.Coverage.Complete || r.Family != ClassSSRF || !r.Evidence.Localized || r.Evidence.Start != i || r.Evidence.End != i+len(tc.span) ||
			r.Evidence.Decoded != (tc.span == encoded) || shadow.WouldBlock() || len(r.Candidates) == 0 || r.Candidates[0].Family != ClassSSRF {
			t.Errorf("%s: alert=%t review=%t family=%q evidence=%+v candidates=%d block=%t", tc.mode, r.Alert, r.Review, r.Family, r.Evidence, len(r.Candidates), shadow.WouldBlock())
		}
		if r.Attribution == string(HTTPAlertMorpheme) && (r.Uncertainty&RequiresFieldContext == 0 || r.ShouldBlock(DetectionPolicy{Source: HTTPRequestRisk, AlertAt: .01, BlockAt: .02})) {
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
		if err != nil || r.Attribution == string(HTTPAlertMorpheme) && r.Family == ClassSSRF || sh.WouldBlock() {
			t.Errorf("unexpected service observation %q: %v %s (%v)", b, r.Alert, r.Family, err)
		}
	}
}

func TestServiceObservationNeedsSoleIntactField(t *testing.T) {
	w := new(HTTPRegionWorkspace)
	defer w.Close()
	w.views.fields = make([]httpFieldMeta, 1)
	m := &w.views.fields[0]
	m.component = httpValueOnly
	m.keepIsland(islandDecision{family: ClassSSRF, contextual: true, end: 20})
	m.island.service, m.island.explanation = true, true
	region := HTTPRegion{Index: 0, Location: LocBody}
	region.Vector[DimPrimSSRFNetScheme] = 1
	for _, vary := range []func(*HTTPDetection, *HTTPRegion){
		func(r *HTTPDetection, v *HTTPRegion) { r.BaseAlert = false },
		func(r *HTTPDetection, v *HTTPRegion) { r.Incomplete = true },
		func(r *HTTPDetection, v *HTTPRegion) { r.Regions.SelectionCapped = true },
		func(r *HTTPDetection, v *HTTPRegion) { r.PolicyViolation = 1 },
		func(r *HTTPDetection, v *HTTPRegion) { v.Vector[DimPrimSSRFNetScheme] = 0 },
		func(r *HTTPDetection, v *HTTPRegion) { v.Vector[DimHTTPParamRepeated] = 1 },
		func(r *HTTPDetection, v *HTTPRegion) {
			v.Vector[DimHTTPParamRole] = float32(HTTPRoleCredential) / float32(HTTPRoleMetadata)
		},
		func(r *HTTPDetection, v *HTTPRegion) { v.Location = LocHeader },
		func(r *HTTPDetection, v *HTTPRegion) { v.Index = 1 },
		func(r *HTTPDetection, v *HTTPRegion) { v.Identifier = true },
	} {
		var r HTTPDetection
		r.BaseAlert, r.Review = true, true
		r.Regions.Fields = []HTTPRegion{region}
		vary(&r, &r.Regions.Fields[0])
		w.confirmReviewedField(&r, 0)
		if r.Alert || !r.Review || !m.island.explanation {
			t.Fatal("unrelated or protected review was lost")
		}
	}
	var r HTTPDetection
	r.BaseAlert, r.Review = true, true
	r.Regions.Fields = []HTTPRegion{region}
	w.confirmReviewedField(&r, 0)
	if !r.Alert || r.Review || r.Outcome != HTTPReviewAlerted || m.island.explanation || r.Attribution.Source != HTTPAlertMorpheme {
		t.Fatal("intact service observation lost")
	}
}
