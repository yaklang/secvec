//go:build minirehs_regions

package secvec

import (
	"bytes"
	"net/url"
	"reflect"
	"testing"
)

func TestMemberWriteFieldScope(t *testing.T) {
	e, err := NewExperimentalMorphemeEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	w := new(HTTPRegionWorkspace)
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
		raw, err := FrameModeBytes(tc.mode, tc.value)
		if err != nil {
			t.Fatal(err)
		}
		_, sh, r, err := e.HTTPDet.ShadowResultWithCandidatesInto(raw, e.HTTPCfg, nil, w, HTTPInputComplete)
		if err != nil {
			t.Fatal(err)
		}
		_, prior, p, err := e.HTTPDet.ShadowResultInto(raw, e.HTTPCfg, nil, w, HTTPInputComplete)
		if err != nil || !reflect.DeepEqual(r.DetectionResult, p) || !reflect.DeepEqual(prior, sh) {
			t.Fatalf("candidate parity for %s", tc.mode)
		}
		i := bytes.Index(raw, []byte(tc.span))
		// An existing value alert only borrows a span. The contextual
		// restriction applies to observations sourced by this reducer.
		added := r.Attribution == string(HTTPAlertMorpheme)
		if !r.Alert || r.Review || !r.Coverage.Complete || sh.WouldBlock() || added && r.Uncertainty&RequiresFieldContext == 0 ||
			r.Family != ClassProtoPollution || !r.Evidence.Localized || i < 0 || r.Evidence.Start != i || r.Evidence.End != i+len(tc.span) || r.Evidence.Decoded != tc.decoded ||
			added && r.ShouldBlock(DetectionPolicy{Source: HTTPRequestRisk, AlertAt: .01, BlockAt: .02}) {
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
		if err != nil || r.Family == ClassProtoPollution {
			t.Errorf("admitted other field %v %+v", err, r)
		}
	}
}

func TestMemberWriteProtectedReview(t *testing.T) {
	w := new(HTTPRegionWorkspace)
	defer w.Close()
	w.views.fields = make([]httpFieldMeta, 1)
	m := &w.views.fields[0]
	m.component = httpValueOnly
	m.keepIsland(islandDecision{family: ClassProtoPollution, contextual: true, end: 20})
	m.island.explanation = true
	v := HTTPRegion{Index: 0, Location: LocBody}
	v.Vector[Dim2xFormatProtoAnomaly], v.Vector[DimHTTPParamComplete] = 1, 1
	for _, change := range []func(*HTTPDetection, *HTTPRegion){
		func(r *HTTPDetection, v *HTTPRegion) { r.BaseAlert = false },
		func(r *HTTPDetection, v *HTTPRegion) { r.PolicyViolation = 1 },
		func(r *HTTPDetection, v *HTTPRegion) { r.Incomplete = true },
		func(r *HTTPDetection, v *HTTPRegion) { r.Regions.SelectionCapped = true },
		func(r *HTTPDetection, v *HTTPRegion) { r.Signals = 1 },
		func(r *HTTPDetection, v *HTTPRegion) { v.Vector[DimHTTPParamRepeated] = 1 },
		func(r *HTTPDetection, v *HTTPRegion) { v.Vector[DimHTTPParamContainerConflict] = 1 },
		func(r *HTTPDetection, v *HTTPRegion) { v.Vector[DimHTTPParamComplete] = 0 },
		func(r *HTTPDetection, v *HTTPRegion) { v.Vector[Dim2xFormatProtoAnomaly] = 0 },
		func(r *HTTPDetection, v *HTTPRegion) { v.Location = LocHeader },
		func(r *HTTPDetection, v *HTTPRegion) { v.Identifier = true },
		func(r *HTTPDetection, v *HTTPRegion) { v.Index = 1 },
	} {
		var r HTTPDetection
		r.BaseAlert, r.Review = true, true
		r.Regions.Fields = []HTTPRegion{v}
		change(&r, &r.Regions.Fields[0])
		w.confirmReviewedField(&r, 0)
		if !r.Review || r.Alert || !m.island.explanation {
			t.Fatal("protected review overwritten")
		}
	}
	var r HTTPDetection
	r.BaseAlert, r.Review = true, true
	r.Regions.Fields = []HTTPRegion{v}
	w.confirmReviewedField(&r, 0)
	if !r.Alert || r.Review || r.Attribution.Source != HTTPAlertMorpheme || m.island.explanation {
		t.Fatal("missing confirmed observation")
	}
}

// The percent placeholder belongs to the scalar. A true transport
// error or fields in different locations cannot supply that proof.
func TestMemberPropertyList(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, e := DefaultHTTPDetector()
	if e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"query", "form", "http", "json"} {
		req, span := islandRequest(t, mode, palettePair)
		out, sh, r, e := d.ShadowResultInto(req, cfg, nil, w, HTTPInputComplete)
		if e != nil || !out.Alert || out.Incomplete || out.Review || out.Attribution.Source != HTTPAlertMorpheme || r.Family != ClassDeserialization || sh.WouldBlock() ||
			r.Uncertainty&RequiresFieldContext == 0 || !r.Evidence.Localized || r.Evidence.Start < 0 || r.Evidence.End > len(req) || r.Evidence.End <= r.Evidence.Start || !bytes.Equal(req[r.Evidence.Start:r.Evidence.End], span) {
			t.Errorf("mode %s alert=%v attribution=%s family=%s observed=%v err=%v", mode, out.Alert, out.Attribution.Source, r.Family, !sh.WouldBlock(), e)
		}
	}
	parts := bytes.Split([]byte(palettePair), []byte("&"))
	for _, request := range []string{
		"GET /?a=" + url.QueryEscape(string(parts[0])) + "&b=" + url.QueryEscape(string(parts[1])) + " HTTP/1.1\r\nHost: example.test\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: example.test\r\nAccept: " + palettePair + "\r\n\r\n",
		"GET /?a=" + url.QueryEscape(url.QueryEscape(palettePair)) + " HTTP/1.1\r\nHost: example.test\r\n\r\n",
	} {
		out, _, _, e := d.ShadowResultInto([]byte(request), cfg, nil, w, HTTPInputComplete)
		if e != nil || out.Attribution.Source == HTTPAlertMorpheme {
			t.Errorf("unexpected field ownership %#v %v", out.Attribution, e)
		}
	}
}
