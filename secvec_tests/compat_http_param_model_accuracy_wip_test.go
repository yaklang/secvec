//go:build secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/secvec"
	"reflect"
	"slices"
	"testing"
)

func TestHTTPParamReportCompatibility(t *testing.T) {
	e, err := secvec.NewDefaultEngine()
	if err != nil {
		t.Fatal(err)
	}
	m, err := secvec.DefaultHTTPParamModel()
	if err != nil {
		t.Fatal(err)
	}
	meta := secvec.FlowMeta{LatencyMs: 15}
	req := []byte("GET /browse?q=shirt&q=blue&page=1 HTTP/1.1\r\nHost: shop.example.test\r\nUser-Agent: Mozilla/5.0\r\nAccept: image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8\r\nIf-None-Match: \"22164965-c0f\"\r\n\r\n")
	resp := []byte("HTTP/1.1 500 Error\r\nContent-Type: text/plain\r\n\r\nError")
	got := e.AnalyzeHTTPWithParamModel(req, nil, meta, m)
	withResp := e.AnalyzeHTTPWithParamModel(req, resp, meta, m)
	if !reflect.DeepEqual(got.Legacy, e.AnalyzeHTTP(req, nil, meta)) || !reflect.DeepEqual(withResp.Legacy, e.AnalyzeHTTP(req, resp, meta)) {
		t.Fatal("legacy report changed")
	}
	if got.Alert || got.Review || !slices.Equal(got.Fields, withResp.Fields) {
		t.Fatal("unexpected alert or response leakage")
	}
	views := secvec.EmbedHTTPParams2x(req)
	if len(views) == 0 || len(got.Fields) != len(views) || len(got.Fields) != len(got.Legacy.Dissection.Params) {
		t.Fatal("field order or count lost")
	}
	for i := range views {
		if got.Fields[i] != m.Predict(&views[i]) {
			t.Fatalf("mismatched field %d", i)
		}
	}
	for _, empty := range []*secvec.HTTPParamModel{nil, {}} {
		plain := e.AnalyzeHTTPWithParamModel(req, nil, meta, empty)
		if plain.Alert || plain.Review || plain.Fields != nil || !reflect.DeepEqual(got.Legacy, plain.Legacy) {
			t.Fatal("unexpected default fusion")
		}
	}
	// Repeated names must retain separate field decisions and a previously
	// returned report must survive reuse of the scratch space.
	repeated := []byte("GET /?q=blue&q=%3Csvg%2Fonload%3Dalert(1)%3E HTTP/1.1\r\nHost: shop.example.test\r\n\r\n")
	pair := e.AnalyzeHTTPWithParamModel(repeated, nil, meta, m)
	if !pair.Alert || pair.Review || len(pair.Fields) != 2 || pair.Fields[0].IsAttack || !pair.Fields[1].HighConfidence {
		t.Fatalf("unexpected repeated field decisions %+v", pair.Fields)
	}
	if !reflect.DeepEqual(pair.Legacy, e.AnalyzeHTTP(repeated, nil, meta)) ||
		!reflect.DeepEqual(got, e.AnalyzeHTTPWithParamModel(req, nil, meta, m)) {
		t.Fatal("legacy or previously owned result changed")
	}
}
