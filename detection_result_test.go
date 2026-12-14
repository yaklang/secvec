package secvec

import (
	"bytes"
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestDetectionPolicy(t *testing.T) {
	p := DetectionPolicy{Source: PayloadRankingRisk, ReviewAt: .2, AlertAt: .5, BlockAt: .9}
	r := DetectionResult{Coverage: DetectionCoverage{Complete: true}, RiskSource: PayloadRankingRisk}
	for _, tt := range []struct {
		score float64
		want  Recommendation
	}{
		{0, Recommendation{}}, {math.Nextafter(.2, 0), Recommendation{}},
		{.2, Recommendation{Review: true}}, {math.Nextafter(.5, 0), Recommendation{Review: true}},
		{.5, Recommendation{Alert: true}}, {math.Nextafter(.9, 0), Recommendation{Alert: true}},
		{.9, Recommendation{Alert: true, Block: true}}, {1, Recommendation{Alert: true, Block: true}},
	} {
		r.RiskScore = tt.score
		got, err := r.Recommend(p)
		if err != nil || got != tt.want || r.ShouldAlert(p) != got.Alert || r.ShouldBlock(p) != got.Block || r.ShouldReview(p) != got.Review {
			t.Fatalf("score %g: %+v %v", tt.score, got, err)
		}
	}
	zero := DetectionPolicy{}
	if r.ShouldBlock(zero) || r.ShouldAlert(zero) || r.ShouldReview(zero) {
		t.Fatal("score changed default decision")
	}
	r.Alert = true
	if !r.ShouldAlert(zero) || r.ShouldBlock(zero) {
		t.Fatal("unexpected native policy")
	}
	original := r
	for _, bad := range []DetectionPolicy{
		{AlertAt: .9}, {Source: HTTPRequestRisk, AlertAt: .9}, {Source: "other", AlertAt: .4},
		{Source: p.Source, BlockAt: .5}, {Source: p.Source, ReviewAt: .9, AlertAt: .4},
		{Source: p.Source, AlertAt: .7, BlockAt: .6}, {Source: p.Source, AlertAt: 1.1},
		{Source: p.Source, AlertAt: .4, BlockAt: math.NaN()}, {Source: p.Source, AlertAt: .7, ReviewAt: -1},
		{Source: p.Source, AlertAt: math.Inf(1)},
	} {
		if rec, err := r.Recommend(bad); err == nil || rec != (Recommendation{Review: true}) || r.ShouldBlock(bad) {
			t.Fatalf("invalid policy %+v accepted", bad)
		}
	}
	for _, score := range []float64{-1, math.Inf(1), math.NaN(), 2} {
		r.RiskScore = score
		if _, err := r.Recommend(p); err == nil || !r.ShouldReview(p) {
			t.Fatal("accepted invalid score")
		}
	}
	for _, change := range []func(*DetectionResult){
		func(r *DetectionResult) { r.Review = true },
		func(r *DetectionResult) { r.Coverage.Complete = false },
		func(r *DetectionResult) { r.Coverage.Issues = HTTPFieldLimit },
		func(r *DetectionResult) { r.Uncertainty = UnverifiedCapture },
		func(r *DetectionResult) { r.Uncertainty = LimitedSyntax },
	} {
		r = original
		change(&r)
		if got, err := r.Recommend(p); err != nil || got != (Recommendation{Review: true}) {
			t.Fatalf("uncertain input %+v %v", got, err)
		}
	}
	if (DetectionResult{}).ShouldAlert(zero) || !(DetectionResult{}).ShouldReview(zero) {
		t.Fatal("uninitialized observation treated as complete")
	}
}

func TestDetectPayloadResult(t *testing.T) {
	ranker, err := DecodePayloadRankModel(rankFixture(88 + 16))
	if err != nil {
		t.Fatal(err)
	}
	for _, get := range []func() (*Model, error){DefaultPayloadModel, DefaultPayloadModel64} {
		m, err := get()
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range [][]byte{nil, []byte("ordinary private note"), []byte("category%20one"), []byte("\x00\xff"), []byte(strings.Repeat("~~~\nvalue(item)\n~~~\n\n", 600))} {
			start := bytes.Clone(b)
			legacy, rank, err := m.DetectPayloadWithRank(b, ranker)
			if err != nil {
				t.Fatal(err)
			}
			opt := payloadRankOptions()
			var observations []DetectionSyntax
			if _, err = m.DetectPayloadWithStructure(b, opt, func(p PayloadStructure) { observations = append(observations, detectionSyntax(&p.Structure)) }); err != nil {
				t.Fatal(err)
			}
			for _, o := range []PayloadResultOptions{{}, {Syntax: opt}, {Ranker: ranker}} {
				r, err := m.DetectPayloadResult(b, o)
				if err != nil || r.Alert != legacy.Alert || r.Review != legacy.Review || r.Coverage.Complete == legacy.Incomplete || r.Family != legacy.Family || r.AttackProbability != nil || r.Evidence.Field != nil || !bytes.Equal(b, start) {
					t.Fatalf("changed payload result %+v %v", r, err)
				}
				if len(b) == 0 {
					if !r.ShouldReview(DetectionPolicy{}) || r.RiskSource != "" || r.Confidence != nil || r.Syntax != nil {
						t.Fatal("fabricated evidence")
					}
					continue
				}
				if r.Evidence.Segment != legacy.Evidence.Index || r.Evidence.Start != legacy.Evidence.ByteStart || r.Evidence.End != legacy.Evidence.ByteEnd || r.Coverage.InputBytes != len(b) || r.Coverage.PayloadBytes != len(b) || r.Coverage.Segments != len(observations) {
					t.Fatal("payload coverage mismatch")
				}
				if r.Confidence == nil || r.Confidence.Label != legacy.Prediction.Label || r.Confidence.Score != legacy.Prediction.Confidence {
					t.Fatal("wrong confidence source")
				}
				if o.Ranker != nil {
					if r.RiskScore != rank.Score || r.RiskSource != PayloadRankingRisk {
						t.Fatal("rank changed")
					}
				} else if r.RiskScore != float64(legacy.Risk) || r.RiskSource != PayloadEvidenceRisk {
					t.Fatal("risk changed")
				}
				if o == (PayloadResultOptions{}) {
					if r.Syntax != nil {
						t.Fatal("syntax without an observer")
					}
				} else if !reflect.DeepEqual(r.Syntax, &observations[legacy.Evidence.Index]) {
					t.Fatal("syntax from wrong segment")
				}
				data, err := json.Marshal(r)
				if err != nil || bytes.Contains(data, []byte("private")) || bytes.Contains(data, []byte("attack_probability")) {
					t.Fatal("unexpected result serialization")
				}
			}
		}
		for _, o := range []PayloadResultOptions{
			{Ranker: new(PayloadRankModel)}, {Ranker: ranker, Syntax: payloadRankOptions()},
			{Syntax: ragel.SyntaxOptions{MaxBytes: 33}},
		} {
			if r, err := m.DetectPayloadResult([]byte("input"), o); err == nil || !r.ShouldReview(DetectionPolicy{}) || r.Coverage.Complete {
				t.Fatal("invalid observation accepted")
			}
		}
	}
}
