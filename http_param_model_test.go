package secvec

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
	"reflect"
	"slices"
	"testing"
)

func TestHTTPParamModel(t *testing.T) {
	m, err := DefaultHTTPParamModel()
	if err != nil {
		t.Fatal(err)
	}
	if m.InputDim() != DimHTTPParamSketchStart {
		t.Fatalf("unexpected trained width %d", m.InputDim())
	}
	views := EmbedHTTPParams2x([]byte("GET /?page=42 HTTP/1.1\r\n\r\n"))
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
	if m.Predict(nil) != (HTTPParamPrediction{}) || new(HTTPParamModel).Predict(&v) != (HTTPParamPrediction{}) {
		t.Fatal("missing data produced evidence")
	}
}

func TestHTTPParamModelDecode(t *testing.T) {
	body := embeddedHTTPParam[:len(embeddedHTTPParam)-sha256.Size]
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
			if _, err := DecodeHTTPParamModel(append(b, sum[:]...)); err == nil {
				t.Fatal("accepted malformed model with valid checksum")
			}
		})
	}
	corrupt := slices.Clone(embeddedHTTPParam)
	corrupt[len(corrupt)-1] ^= 1
	for _, bad := range [][]byte{nil, body[:43], corrupt} {
		if _, err := DecodeHTTPParamModel(bad); err == nil {
			t.Fatal("accepted bad model")
		}
	}
}

func TestHTTPParamReportCompatibility(t *testing.T) {
	e, err := NewDefaultEngine()
	if err != nil {
		t.Fatal(err)
	}
	m, err := DefaultHTTPParamModel()
	if err != nil {
		t.Fatal(err)
	}
	meta := FlowMeta{LatencyMs: 15}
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
	views := EmbedHTTPParams2x(req)
	if len(views) == 0 || len(got.Fields) != len(views) || len(got.Fields) != len(got.Legacy.Dissection.Params) {
		t.Fatal("field order or count lost")
	}
	for i := range views {
		if got.Fields[i] != m.Predict(&views[i]) {
			t.Fatalf("mismatched field %d", i)
		}
	}
	for _, empty := range []*HTTPParamModel{nil, {}} {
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

func TestHTTPParamTriage(t *testing.T) {
	// A tiny model with margins -1 and +1. Each threshold is inclusive.
	m := &HTTPParamModel{width: 88, weak: 0, decision: .5, high: 1, trees: [][]httpParamNode{
		{{feature: 0, value: .5, left: 1, right: 2}, {feature: httpParamLeaf, value: -1}, {feature: httpParamLeaf, value: 1}},
	}}
	w := &httpParamViews{fields: make([]httpFieldMeta, 2), out: make([]HTTPParamVector, 2)}
	w.out[1][0] = 1
	w.fields[0].decision = fieldHit
	low := Prediction{IsAttack: true, Confidence: .52}
	hit := ParamHit{Name: "q", Location: LocQuery, Value: "same", Verdict: low}
	r := FlowAnalysisReport{TopPayload: low, ParamHits: []ParamHit{hit}}
	check := func(name string, alert, review bool) {
		t.Helper()
		got := m.assess(r, w)
		if got.Alert != alert || got.Review != review {
			t.Errorf("%s: alert=%t review=%t", name, got.Alert, got.Review)
		}
	}
	check("sibling score alone", false, true)
	w.fields[0].broken = true
	check("incomplete field", true, false)
	w.fields[0].broken = false
	r.RequestVerdict = low
	check("request", true, false)
	r.RequestVerdict = Prediction{}
	for _, c := range []float32{.85, .95} {
		r.ParamHits[0].Verdict.Confidence = c
		check("protected tier", true, false)
	}
	r.ParamHits[0] = hit
	w.fields[0].decision = fieldUnmarked
	check("unattributed", true, false)
	w.fields[1].decision = fieldHit
	check("same field support", true, false)
	w.fields[1].decision = fieldUnmarked
	r.ParamHits = nil
	check("positive fallback", true, false)
	r.TopPayload = Prediction{}
	check("no local risk", false, false)
	w.out[1][DimHTTPParamRisk] = 1
	check("independent evidence", true, false)
	w.fields[1].decision = fieldExcluded
	check("excluded metadata", false, false)
}
