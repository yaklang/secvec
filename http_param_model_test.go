package secvec

import (
	"testing"
)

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
