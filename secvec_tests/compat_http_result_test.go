//go:build minirehs_regions

package secvec_tests

import (
	"bytes"
	"encoding/json"
	"reflect"

	"testing"

	"github.com/yaklang/secvec"
)

func TestHTTPResultCoverage(t *testing.T) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	p := secvec.DetectionPolicy{Source: secvec.HTTPRequestRisk, AlertAt: .01, BlockAt: .01}
	for _, input := range []secvec.HTTPInputState{secvec.HTTPInputComplete, secvec.HTTPInputUnknown, secvec.HTTPInputPartial, 255, secvec.HTTPInputComplete} {
		r, err := d.DetectResultInto([]byte(shadowExample), cfg, nil, w, input)
		if (err != nil) != (input == 255) {
			t.Fatalf("invalid state %d error %v", input, err)
		}
		complete := input == secvec.HTTPInputComplete
		if r.Coverage.Complete != complete || r.ShouldReview(p) == complete || r.ShouldBlock(p) != complete || r.ShouldAlert(p) != complete || r.ShouldBlock(secvec.DetectionPolicy{}) {
			t.Fatalf("input %d flags %+v", input, r)
		}
		if !complete && r.Uncertainty&secvec.UnverifiedCapture == 0 {
			t.Fatal("capture assumed")
		}
	}
	for _, worker := range []*secvec.HTTPRegionWorkspace{nil, w} {
		r, err := d.DetectResultInto(nil, cfg, nil, worker, secvec.HTTPInputComplete)
		if err == nil || !r.ShouldReview(p) || r.RiskSource != "" || r.Coverage.Complete || r.Evidence.Field != nil {
			t.Fatal("fabricated result after error")
		}
	}
	cfg.Limits.MaxBytes = 1
	r, err := d.DetectResultInto([]byte(shadowExample), cfg, nil, w, secvec.HTTPInputComplete)
	if err != nil || r.Coverage.Complete || !r.ShouldReview(p) || r.ShouldBlock(p) || r.Coverage.Issues == 0 {
		t.Fatalf("budget %+v %v", r, err)
	}
}

func TestHTTPResultScoreAndTraceReuse(t *testing.T) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	for _, raw := range [][]byte{regionCookieRequest(48), nil, []byte(shadowExample), regionCookieRequest(2)} {
		result, err := d.DetectResultInto(raw, cfg, nil, w, secvec.HTTPInputComplete)
		if w.TraceState().Wire || w.TraceState().Detached {
			t.Fatal("borrowed trace survived detection")
		}
		if len(raw) == 0 {
			if err == nil || !result.Review {
				t.Fatal("empty input")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		// Independent reference using the original full forest.
		native, err := d.DetectInto(raw, cfg, nil, w)
		if err != nil {
			t.Fatal(err)
		}
		model, err := secvec.DefaultHTTPMultiModel()
		if err != nil {
			t.Fatal(err)
		}
		v := native.RequestVector(w.GlobalProjection())
		want := model.Predict(&v).Score
		scored, shadow, err := d.ShadowInto(raw, cfg, nil, w, secvec.HTTPShadowOptions{Scores: true, Input: secvec.HTTPInputComplete})
		if err != nil || scored.RequestTrees != native.RequestTrees || !shadow.Scored || shadow.RequestScore != want || result.RiskScore != want {
			t.Fatalf("request score or decision changed at %d trees", native.RequestTrees)
		}
	}
}

func TestHTTPResultThenBorrowedVectors(t *testing.T) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	cfg.DisableSparseActive = true
	raw := []byte("GET /shop?item=coat&size=34 HTTP/1.1\r\nHost: example.test\r\n\r\n")
	ref, err := d.DetectInto(raw, cfg, nil, w)
	if err != nil || len(ref.Regions.Fields) == 0 {
		t.Fatalf("missing reference fields, err=%v", err)
	}
	want := ref.Regions.Fields[0].Vector
	if [8]float32(want[secvec.DimHTTPParamSketchStart:]) == [8]float32{} {
		t.Fatal("empty reference sketch")
	}
	for _, input := range [][]byte{nil, raw} {
		_, err = d.DetectResultInto(input, cfg, nil, w, secvec.HTTPInputComplete)
		if (err != nil) != (input == nil) || w.TraceState().OmitKeySketch {
			t.Fatalf("workspace state after detached result, err=%v", err)
		}
		for _, scores := range []bool{true, false} {
			got, _, err := d.ShadowInto(raw, cfg, nil, w, secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete, Scores: scores})
			if err != nil || len(got.Regions.Fields) == 0 || got.Regions.Fields[0].Vector != want {
				t.Fatalf("borrowed field changed, scores=%t err=%v", scores, err)
			}
		}
	}
}

func TestHTTPShadowResultInto(t *testing.T) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	var native, detached secvec.HTTPRegionWorkspace
	defer native.Close()
	defer detached.Close()
	for _, x := range []*secvec.HTTPRegionWorkspace{w, &native, &detached} {
		x.SetFramingOptions(secvec.HTTPFramingOptions{WireMessage: true})
		if err := x.SetStructureOptions(secvec.FieldRankStructure()); err != nil {
			t.Fatal(err)
		}
	}
	var kept secvec.DetectionResult
	var before []byte
	for _, text := range []string{
		shadowExample,
		"GET /?q=1+AND+71%3D71 HTTP/1.1\r\nHost: shop.invalid\r\n\r\n",
		"GET /?id=400 HTTP/1.1\r\nHost: shop.invalid\r\n\r\n",
		"POST / HTTP/1.1\r\nHost: shop.invalid\r\nContent-Type: application/json\r\nContent-Length: 56\r\n\r\n{}",
		"", shadowExample,
	} {
		for _, input := range []secvec.HTTPInputState{secvec.HTTPInputComplete, secvec.HTTPInputPartial, secvec.HTTPInputUnknown} {
			raw := []byte(text)
			det, advice, result, err := d.ShadowResultInto(raw, cfg, nil, w, input)
			wantDet, wantAdvice, e1 := d.ShadowInto(raw, cfg, nil, &native, secvec.HTTPShadowOptions{Input: input, Scores: true})
			wantResult, e2 := d.DetectResultInto(raw, cfg, nil, &detached, input)
			if (err != nil) != (e1 != nil) || (err != nil) != (e2 != nil) || !reflect.DeepEqual(det, wantDet) ||
				advice != wantAdvice || !reflect.DeepEqual(result, wantResult) {
				t.Fatalf("%q, capture %v: mismatched detector, shadow or detached result (%v, %v, %v)", text, input, err, e1, e2)
			}
			if w.TraceState().Wire || w.TraceState().Detached || w.TraceState().OmitKeySketch || w.TraceState().Shadowing {
				t.Fatal("workspace retained trace or scoring flags")
			}
			if before == nil && result.Evidence.Field != nil {
				kept = result
				before, err = json.Marshal(kept)
				if err != nil {
					t.Fatal(err)
				}
			}
			clear(raw)
		}
	}
	after, err := json.Marshal(kept)
	if err != nil || before == nil || !bytes.Equal(before, after) {
		t.Fatal("detached evidence changed on reuse")
	}
	for _, tc := range []struct {
		w     *secvec.HTTPRegionWorkspace
		state secvec.HTTPInputState
	}{{nil, secvec.HTTPInputComplete}, {w, secvec.HTTPInputPartial + 1}} {
		_, s, r, err := d.ShadowResultInto([]byte(shadowExample), cfg, nil, tc.w, tc.state)
		if err == nil || s.Action != secvec.HTTPReview || s.WouldBlock() || r.Coverage.Complete || !r.Review {
			t.Fatal("invalid configuration must remain unresolved")
		}
	}
}
