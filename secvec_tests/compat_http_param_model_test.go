package secvec_tests

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
	"reflect"
	"slices"
	"testing"

	"github.com/yaklang/secvec"
)

func TestHTTPParamModel(t *testing.T) {
	m, err := secvec.DefaultHTTPParamModel()
	if err != nil {
		t.Fatal(err)
	}
	if m.InputDim() != secvec.DimHTTPParamSketchStart {
		t.Fatalf("unexpected trained width %d", m.InputDim())
	}
	views := secvec.EmbedHTTPParams2x([]byte("GET /?page=42 HTTP/1.1\r\n\r\n"))
	v := views[0]
	pred := m.Predict(&v)
	if pred.Score <= 0 || pred.Score >= 1 || pred.IsAttack || pred.HighConfidence {
		t.Fatalf("ordinary field scored %+v", pred)
	}
	for i := m.InputDim(); i < len(v); i++ {
		v[i] = float32(i)
	}
	if m.Predict(&v) != pred {
		t.Fatal("ignored feature changed prediction")
	}
	if n := testing.AllocsPerRun(100, func() { _ = m.Predict(&v) }); n != 0 {
		t.Fatalf("field scoring allocated %g times", n)
	}
	if m.Predict(nil) != (secvec.HTTPParamPrediction{}) || new(secvec.HTTPParamModel).Predict(&v) != (secvec.HTTPParamPrediction{}) {
		t.Fatal("missing data produced evidence")
	}
}

func TestHTTPParamModelDecode(t *testing.T) {
	paramAsset := httpParamAsset(t)
	body := paramAsset[:len(paramAsset)-sha256.Size]
	for _, tc := range []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{"magic", func(b []byte) []byte { b[0] = 0; return b }},
		{"width", func(b []byte) []byte { b[8] = 89; return b }},
		{"trees", func(b []byte) []byte { binary.LittleEndian.PutUint16(b[10:], 0); return b }},
		{"nonfinite", func(b []byte) []byte { binary.LittleEndian.PutUint64(b[12:], math.Float64bits(math.NaN())); return b }},
		{"cuts", func(b []byte) []byte { binary.LittleEndian.PutUint64(b[20:], math.Float64bits(100)); return b }},
		{"empty tree", func(b []byte) []byte { b[44] = 0; return b }},
		{"feature", func(b []byte) []byte { b[45] = b[8]; return b }},
		{"cycle", func(b []byte) []byte { b[46] = 0; return b }},
		{"outside", func(b []byte) []byte { b[47] = b[44]; return b }},
		{"alias", func(b []byte) []byte { b[46] = b[47]; return b }},
		{"truncated", func(b []byte) []byte { return b[:len(b)-1] }},
		{"tail", func(b []byte) []byte { return append(b, 0) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := tc.mutate(slices.Clone(body))
			sum := sha256.Sum256(b)
			if _, err := secvec.DecodeHTTPParamModel(append(b, sum[:]...)); err == nil {
				t.Fatal("accepted malformed model with valid checksum")
			}
		})
	}
	corrupt := slices.Clone(paramAsset)
	corrupt[len(corrupt)-1] ^= 1
	for _, bad := range [][]byte{nil, body[:43], corrupt} {
		if _, err := secvec.DecodeHTTPParamModel(bad); err == nil {
			t.Fatal("accepted bad model")
		}
	}
}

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
