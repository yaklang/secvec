package secvec_tests

import (
	"math"

	"testing"

	"github.com/yaklang/secvec"
)

func TestDetectionPolicy(t *testing.T) {
	p := secvec.DetectionPolicy{Source: secvec.PayloadRankingRisk, ReviewAt: .2, AlertAt: .5, BlockAt: .9}
	r := secvec.DetectionResult{Coverage: secvec.DetectionCoverage{Complete: true}, RiskSource: secvec.PayloadRankingRisk}
	for _, tt := range []struct {
		score float64
		want  secvec.Recommendation
	}{
		{0, secvec.Recommendation{}}, {math.Nextafter(.2, 0), secvec.Recommendation{}},
		{.2, secvec.Recommendation{Review: true}}, {math.Nextafter(.5, 0), secvec.Recommendation{Review: true}},
		{.5, secvec.Recommendation{Alert: true}}, {math.Nextafter(.9, 0), secvec.Recommendation{Alert: true}},
		{.9, secvec.Recommendation{Alert: true, Block: true}}, {1, secvec.Recommendation{Alert: true, Block: true}},
	} {
		r.RiskScore = tt.score
		got, err := r.Recommend(p)
		if err != nil || got != tt.want || r.ShouldAlert(p) != got.Alert || r.ShouldBlock(p) != got.Block || r.ShouldReview(p) != got.Review {
			t.Fatalf("score %g: %+v %v", tt.score, got, err)
		}
	}
	zero := secvec.DetectionPolicy{}
	if r.ShouldBlock(zero) || r.ShouldAlert(zero) || r.ShouldReview(zero) {
		t.Fatal("score changed default decision")
	}
	r.Alert = true
	if !r.ShouldAlert(zero) || r.ShouldBlock(zero) {
		t.Fatal("unexpected native policy")
	}
	original := r
	for _, bad := range []secvec.DetectionPolicy{
		{AlertAt: .9}, {Source: secvec.HTTPRequestRisk, AlertAt: .9}, {Source: "other", AlertAt: .4},
		{Source: p.Source, BlockAt: .5}, {Source: p.Source, ReviewAt: .9, AlertAt: .4},
		{Source: p.Source, AlertAt: .7, BlockAt: .6}, {Source: p.Source, AlertAt: 1.1},
		{Source: p.Source, AlertAt: .4, BlockAt: math.NaN()}, {Source: p.Source, AlertAt: .7, ReviewAt: -1},
		{Source: p.Source, AlertAt: math.Inf(1)},
	} {
		if rec, err := r.Recommend(bad); err == nil || rec != (secvec.Recommendation{Review: true}) || r.ShouldBlock(bad) {
			t.Fatalf("invalid policy %+v accepted", bad)
		}
	}
	for _, score := range []float64{-1, math.Inf(1), math.NaN(), 2} {
		r.RiskScore = score
		if _, err := r.Recommend(p); err == nil || !r.ShouldReview(p) {
			t.Fatal("accepted invalid score")
		}
	}
	for _, change := range []func(*secvec.DetectionResult){
		func(r *secvec.DetectionResult) { r.Review = true },
		func(r *secvec.DetectionResult) { r.Coverage.Complete = false },
		func(r *secvec.DetectionResult) { r.Coverage.Issues = secvec.HTTPFieldLimit },
		func(r *secvec.DetectionResult) { r.Uncertainty = secvec.UnverifiedCapture },
		func(r *secvec.DetectionResult) { r.Uncertainty = secvec.LimitedSyntax },
	} {
		r = original
		change(&r)
		if got, err := r.Recommend(p); err != nil || got != (secvec.Recommendation{Review: true}) {
			t.Fatalf("uncertain input %+v %v", got, err)
		}
	}
	if (secvec.DetectionResult{}).ShouldAlert(zero) || !(secvec.DetectionResult{}).ShouldReview(zero) {
		t.Fatal("uninitialized observation treated as complete")
	}
}
