package secvec

import (
	"math"
	"testing"
)

func TestBinaryEvaluationCountsWrongFamilyAsDetected(t *testing.T) {
	model, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	train, _ := BuildPayloadBenchmarkDataset()
	for _, sample := range train {
		p := model.predictWithPayload(sample.inputVector(), sample.RawPayload, false, true)
		if !p.IsAttack || p.Label == ClassSQLi {
			continue
		}
		attack, benign := sample, sample
		attack.Label, benign.Label = ClassSQLi, ClassBenignNaturalText
		r := Evaluate(model, []Sample{attack, benign})
		prob := float64(p.AttackProb)
		wantBrier := ((1-prob)*(1-prob) + prob*prob) / 2
		if r.AttackTotal != 1 || r.AttackDetected != 1 || r.AttackRecall != 1 || r.BenignFP != 1 ||
			r.OverallAccuracy != 0 || math.Abs(r.AttackBrierScore-wantBrier) > 1e-7 {
			t.Fatalf("binary and family metrics: %+v", r)
		}
		return
	}
	t.Fatal("expected a built-in attack prediction")
}
