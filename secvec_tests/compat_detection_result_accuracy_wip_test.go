//go:build secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"encoding/json"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"reflect"
	"strings"
	"testing"
)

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
