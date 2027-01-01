//go:build secvec_accuracy_wip

package main

import (
	"strings"
	"testing"
)

func TestTriageNeverCombinesProtocolTextWithFieldOffsets(t *testing.T) {
	const prefix = "GET /list"
	const header = " HTTP/1.1\r\nHost: example.test\r\n"
	end := "User-Agent: " + strings.Repeat("(", 40) + "\r\nCookie: k=4+2=6\r\n\r\n"
	headerOnly := RunTriage(CaseInput{Mode: "http", Input: prefix + header + end})
	if headerOnly.Baseline.HTTPFields != 0 || headerOnly.Morpheme.HasOverflow || headerOnly.Morpheme.BytesScanned != 0 || headerOnly.Morpheme.Field != nil {
		t.Fatal("protocol bytes entered the diagnostic view")
	}
	const value = "42%27+OR+6%2B5%3D11--"
	raw := prefix + "?note=other&v=" + value + header + end
	rep := RunTriage(CaseInput{Mode: "http", Input: raw, Expected: "attack", Contrast: value})
	x := rep.Morpheme
	if rep.Baseline.HTTPFields != 2 || x.Field == nil || x.Field.Location != "query" || x.HasOverflow || int(x.BytesScanned) != len(value) ||
		rep.Contrast == nil || rep.Contrast.Semantic128CosineSim < .999999 {
		t.Fatalf("unexpected selection %+v %+v", x.Field, rep.Contrast)
	}
	if rep.Baseline.Surface == "http_detector" {
		s := x.Field.Wire
		if s == nil || raw[s[0]:s[1]] != value || !x.Field.Attributed || rep.Baseline.ShadowAction == "" {
			t.Fatalf("missing wire trace %+v", x.Field)
		}
	}
	found := false
	for _, g := range x.Islands {
		if g.OperandSpan == nil || g.OperatorSpan == nil {
			continue
		}
		op, rhs := g.OperatorSpan, g.OperandSpan
		if value[op[0]:op[1]] == "OR" && value[rhs[0]:rhs[1]] == "6%2B5%3D11" && g.OperandTruth == "ConstantTrue" {
			found = true
		}
	}
	if !found {
		t.Errorf("missing field-relative relation %+v", x.Islands)
	}
}

func TestTriageDoesNotScoreOverflowAsClean(t *testing.T) {
	rep := RunTriage(CaseInput{Mode: "http", Expected: "benign", Input: "GET /?a=1&z=" + strings.Repeat("(", 32) + "4+4 HTTP/1.1\r\nHost: example.test\r\n\r\n"})
	if rep.Morpheme.OverflowFields == 0 || !rep.Baseline.Incomplete || !rep.Baseline.Review || rep.Recommendation.OutcomeType != "REVIEW" {
		t.Errorf("overflow %+v %+v", rep.Baseline, rep.Recommendation)
	}
}
