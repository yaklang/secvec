package secvec

import (
	"math"
	"testing"
)

func TestHeldOutAttackTemperature(t *testing.T) {
	payload, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	flow, err := DefaultRequestModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []*Model{payload, flow} {
		t.Run(m.Version, func(t *testing.T) {
			var attack, benign string
			for _, class := range m.Classes {
				if class.Meta.IsAttack {
					attack = class.Meta.Name
				} else {
					benign = class.Meta.Name
				}
			}
			// Identical observations can have different outcomes outside the model.
			x := NewPayloadSample2x(benign, "monthly warehouse inventory report", false)
			y := x
			y.Label = attack
			data := []Sample{x, y}
			before := Evaluate(m, data)
			temp := m.MLPTemp
			tuned, err := m.CalibrateAttackTemperature(data)
			if err != nil {
				t.Fatal(err)
			}
			if m == tuned || m.MLPTemp != temp || Evaluate(m, data).AttackBrierScore != before.AttackBrierScore {
				t.Fatal("calibration modified the input model")
			}
			after := Evaluate(tuned, data)
			if after.AttackBrierScore >= before.AttackBrierScore {
				t.Fatalf("expected a better score on ambiguous observations: %f -> %f", before.AttackBrierScore, after.AttackBrierScore)
			}
			modelBytes, err := tuned.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			reloaded, err := DecodeModel(modelBytes)
			if err != nil || reloaded.MLPTemp != tuned.MLPTemp {
				t.Fatalf("reload calibrated temperature: %v", err)
			}
			if got := Evaluate(reloaded, data).AttackBrierScore; math.Abs(got-after.AttackBrierScore) > 1e-7 {
				t.Fatalf("reloaded calibrated probability differs: %g vs %g", got, after.AttackBrierScore)
			}
			for _, invalid := range [][]Sample{nil, {x}, {y}, {{Label: "unrecognized"}, y}} {
				if _, err := m.CalibrateAttackTemperature(invalid); err == nil {
					t.Fatal("accepted incomplete calibration labels")
				}
			}
			invalid := NewSampleSlice(benign, []float32{float32(math.NaN())}, false)
			if _, err := m.CalibrateAttackTemperature([]Sample{invalid, y}); err == nil {
				t.Fatal("accepted a non-finite calibration input")
			}
		})
	}
}

func TestBinaryEvaluationCountsWrongFamilyAsDetected(t *testing.T) {
	model, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	train, _ := BuildPayloadBenchmarkDataset()
	for _, sample := range train {
		p := model.PredictFastSlice(sample.inputVector())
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
