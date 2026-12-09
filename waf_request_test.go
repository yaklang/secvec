package secvec

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestWAFRequestFeatureView(t *testing.T) {
	body := []byte("item=delivery&zone=blue")
	vec, err := EmbedWAFRequest4x("POST", "https://docs.example/orders?id=2", "Application/X-Www-Form-Urlencoded; charset=utf-8", body)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("POST /orders?id=2 HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nitem=delivery&zone=blue")
	want := EmbedWire4x(raw, nil, FlowMeta{}, nil)
	fast, err := EmbedWAFRequest2x("POST", "/orders?id=2", "application/x-www-form-urlencoded", body)
	if err != nil || vec != want || vec.To2x() != fast || fast != EmbedRequest2x(raw) {
		t.Fatal("canonical request and serving vector disagree")
	}
	for _, value := range vec[128:192] {
		if value != 0 {
			t.Fatal("fabricated transport observation")
		}
	}
	for _, r := range []struct{ m, u, ct string }{{"BAD METHOD", "/", ""}, {"GET", "/\r\nmore", ""}, {"POST", "/", "a\nb"}} {
		if _, err := EmbedWAFRequest4x(r.m, r.u, r.ct, nil); err == nil {
			t.Fatal("accepted invalid request fields")
		}
	}
}

func TestWAFLinearServingAndThreshold(t *testing.T) {
	weights := make([]float64, 128)
	weights[0] = 2
	doc, err := json.Marshal(map[string]any{"format": "secvec-waf-linear-v1", "dimension": 128, "weights": weights, "intercept": -1, "logit_threshold": 0})
	if err != nil {
		t.Fatal(err)
	}
	m, err := DecodeWAFRequestModel(bytes.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	var v PVec4x
	v[0] = 0.5
	at, err := m.PredictFeatures(v[:])
	if err != nil || !at.Anomalous || at.AttackProbability != 0.5 {
		t.Fatalf("threshold: %+v, %v", at, err)
	}
	v[0] = 0.49
	below, _ := m.PredictFeatures(v[:])
	if below.Anomalous {
		t.Fatal("decision below threshold")
	}
	if _, err = m.PredictFeatures(v[:64]); err == nil {
		t.Fatal("accepted a short vector")
	}
	req, err := m.PredictRequest("GET", "/items/42", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	wide, _ := EmbedWAFRequest4x("GET", "/items/42", "", nil)
	want, _ := m.PredictFeatures(wide[:])
	if req != want {
		t.Fatalf("request and vector predictions differ: %+v %+v", req, want)
	}
}

func TestWAFFastFeatures(t *testing.T) {
	for _, n := range []int{0, 50, 640, 4096, 1 << 16} {
		body := bytes.Repeat([]byte("a"), n)
		v, err := EmbedFastWAFRequest("POST", "https://store.example/items?q=1&lang=en", "Application/Json; charset=utf-8", body)
		if err != nil {
			t.Fatal(err)
		}
		wide, err := EmbedWAFRequest4x("POST", "/items?q=1&lang=en", "application/json", body)
		if err != nil {
			t.Fatal(err)
		}
		if [64]float32(v[:64]) != [64]float32(wide[192:]) || v[65] != 1 || v[71] != 1 || v[76] != float32(len("/items?q=1&lang=en"))/65536 || v[77] != float32(n)/(1<<20) || v[78] != 2.0/256 || v[79] != 1 {
			t.Fatalf("inconsistent fast view for body size %d", n)
		}
	}
}

func TestWAFDecisionTreeLayout(t *testing.T) {
	doc := []byte(`{"format":"secvec-waf-boosted-v1","feature_view":"waf-fast-v1","dimension":80,"intercept":0,"logit_threshold":0,"trees":[{"features":[0,0,0,0,0,0,0],"thresholds":[1,1,1,1,1,1,1],"leaves":[-1,-1,-1,-1,1,1,1,1]}]}`)
	m, err := DecodeWAFRequestModel(bytes.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	var v [80]float32
	v[0] = 1
	p, err := m.PredictFeatures(v[:])
	if err != nil || p.Anomalous {
		t.Fatal("a split equality must take the left branch")
	}
	v[0] = 2
	p, err = m.PredictFeatures(v[:])
	if err != nil || !p.Anomalous {
		t.Fatal("incorrect right branch")
	}
	if _, err = m.PredictFeatures(make([]float32, 256)); err == nil {
		t.Fatal("accepted incompatible coordinate layout")
	}
	bad := bytes.Replace(doc, []byte(`"features":[0`), []byte(`"features":[80`), 1)
	if _, err = DecodeWAFRequestModel(bytes.NewReader(bad)); err == nil {
		t.Fatal("accepted an invalid coordinate")
	}
}

func TestCleanSegmentResetsReusedEncodingCounters(t *testing.T) {
	eng := getRulesEngine()
	ws := eng.acquireWorkspace()
	defer eng.releaseWorkspace(ws)
	clean := []byte("delivery window for store orders")
	span := SegmentSpan{End: len(clean)}
	for _, reuse := range []bool{false, true} {
		ws.cv.evasionUnicodeHits = 3
		ws.cv.normLen = 9
		var summary segmentSummary
		vec := evaluateSegmentVector(eng, ws, clean, clean, span, 0, SensitivityBalanced, false, 0, false, reuse, &summary)
		if vec[DimEvasionUnicodeSplit] != 0 || ws.cv.evasionUnicodeHits != 0 || ws.cv.normLen != 0 {
			t.Fatalf("clean input inherited encoding counters, reuse=%t", reuse)
		}
	}
}

func TestWAFContentView(t *testing.T) {
	names := WAFContentDimensions()
	if names[0] != "absolute_uri" || names[DimWAFContent-1] != "long_value" {
		t.Fatal("content view coordinate order changed")
	}
	for _, r := range []struct {
		target string
		body   string
	}{
		{"/preview/https%3A%2F%2Fdocs.example.org/help", ""},
		{"/preview?url=https%3A%2F%2Fdocs.example.org/help", ""},
		{"/preview", "url=https%3A%2F%2Fdocs.example.org/help"},
	} {
		v, err := EmbedWAFContent("POST", r.target, "text/plain", []byte(r.body))
		if err != nil || v[0] != 1 || v[1] != 1 || v[7] != 1 || v[14] == 0 {
			t.Fatalf("missing normalized URI features: %v, %v", v[:16], err)
		}
	}
	a, err := EmbedWAFContent("GET", "https://docs.example.org/help", "", nil)
	b, _ := EmbedWAFContent("GET", "/help", "", nil)
	if err != nil || a != b {
		t.Fatal("absolute-form authority entered the content view")
	}
	html, err := EmbedWAFContent("POST", "/preview", "text/html", []byte("<p title='intro'>Guide</p>"))
	if err != nil || html[16] != 1 || html[17] != 1 || html[18] != 1 || html[20] != 0 {
		t.Fatal("incorrect benign markup features")
	}
	if _, err = EmbedWAFContent("BAD METHOD", "/", "", nil); err == nil {
		t.Fatal("invalid method accepted")
	}
}
