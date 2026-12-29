package secvec_tests

import (
	"bytes"
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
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

func TestDetectPayloadResult(t *testing.T) {
	ranker, err := secvec.DecodePayloadRankModel(rankFixture(88 + 16))
	if err != nil {
		t.Fatal(err)
	}
	for _, get := range []func() (*secvec.Model, error){secvec.DefaultPayloadModel, secvec.DefaultPayloadModel64} {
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
			opt := ranker.SyntaxOptions()
			var observations []secvec.DetectionSyntax
			if _, err = m.DetectPayloadWithStructure(b, opt, func(p secvec.PayloadStructure) { observations = append(observations, p.Structure.DetectionSyntax()) }); err != nil {
				t.Fatal(err)
			}
			for _, o := range []secvec.PayloadResultOptions{{}, {Syntax: opt}, {Ranker: ranker}} {
				r, err := m.DetectPayloadResult(b, o)
				if err != nil || r.Alert != legacy.Alert || r.Review != legacy.Review || r.Coverage.Complete == legacy.Incomplete || r.Family != legacy.Family || r.AttackProbability != nil || r.Evidence.Field != nil || !bytes.Equal(b, start) {
					t.Fatalf("changed payload result %+v %v", r, err)
				}
				if len(b) == 0 {
					if !r.ShouldReview(secvec.DetectionPolicy{}) || r.RiskSource != "" || r.Confidence != nil || r.Syntax != nil {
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
					if r.RiskScore != rank.Score || r.RiskSource != secvec.PayloadRankingRisk {
						t.Fatal("rank changed")
					}
				} else if r.RiskScore != float64(legacy.Risk) || r.RiskSource != secvec.PayloadEvidenceRisk {
					t.Fatal("risk changed")
				}
				if o == (secvec.PayloadResultOptions{}) {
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
		for _, o := range []secvec.PayloadResultOptions{
			{Ranker: new(secvec.PayloadRankModel)}, {Ranker: ranker, Syntax: ranker.SyntaxOptions()},
			{Syntax: ragel.SyntaxOptions{MaxBytes: 33}},
		} {
			if r, err := m.DetectPayloadResult([]byte("input"), o); err == nil || !r.ShouldReview(secvec.DetectionPolicy{}) || r.Coverage.Complete {
				t.Fatal("invalid observation accepted")
			}
		}
	}
}
