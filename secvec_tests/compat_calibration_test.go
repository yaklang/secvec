package secvec_tests

import (
	"math"
	"testing"

	"github.com/yaklang/secvec"
)

func TestHeldOutAttackTemperature(t *testing.T) {
	payload, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	flow, err := secvec.DefaultRequestModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []*secvec.Model{payload, flow} {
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
			x := secvec.NewPayloadSample2x(benign, "monthly warehouse inventory report", false)
			y := x
			y.Label = attack
			data := []secvec.Sample{x, y}
			before := secvec.Evaluate(m, data)
			temp := m.MLPTemp
			tuned, err := m.CalibrateAttackTemperature(data)
			if err != nil {
				t.Fatal(err)
			}
			if m == tuned || m.MLPTemp != temp || secvec.Evaluate(m, data).AttackBrierScore != before.AttackBrierScore {
				t.Fatal("calibration modified the input model")
			}
			after := secvec.Evaluate(tuned, data)
			if after.AttackBrierScore >= before.AttackBrierScore {
				t.Fatalf("expected a better score on ambiguous observations: %f -> %f", before.AttackBrierScore, after.AttackBrierScore)
			}
			modelBytes, err := tuned.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			reloaded, err := secvec.DecodeModel(modelBytes)
			if err != nil || reloaded.MLPTemp != tuned.MLPTemp {
				t.Fatalf("reload calibrated temperature: %v", err)
			}
			if got := secvec.Evaluate(reloaded, data).AttackBrierScore; math.Abs(got-after.AttackBrierScore) > 1e-7 {
				t.Fatalf("reloaded calibrated probability differs: %g vs %g", got, after.AttackBrierScore)
			}
			for _, invalid := range [][]secvec.Sample{nil, {x}, {y}, {{Label: "unrecognized"}, y}} {
				if _, err := m.CalibrateAttackTemperature(invalid); err == nil {
					t.Fatal("accepted incomplete calibration labels")
				}
			}
			invalid := secvec.NewSampleSlice(benign, []float32{float32(math.NaN())}, false)
			if _, err := m.CalibrateAttackTemperature([]secvec.Sample{invalid, y}); err == nil {
				t.Fatal("accepted a non-finite calibration input")
			}
		})
	}
}

func TestBinaryEvaluationCountsWrongFamilyAsDetected(t *testing.T) {
	model, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	train, _ := secvec.BuildPayloadBenchmarkDataset()
	for _, sample := range train {
		p := model.PredictSample(&sample, false, false)
		if !p.IsAttack || p.Label == secvec.ClassSQLi {
			continue
		}
		attack, benign := sample, sample
		attack.Label, benign.Label = secvec.ClassSQLi, secvec.ClassBenignNaturalText
		r := secvec.Evaluate(model, []secvec.Sample{attack, benign})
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

func TestNeymanPearsonBiasCalibrationAndCoresetDedup(t *testing.T) {
	model, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	cal := []secvec.Sample{
		secvec.NewPayloadSample2x(secvec.ClassSQLi, "1' UNION ALL SELECT username,password FROM users-- ", false),
		secvec.NewPayloadSample2x(secvec.ClassOpenRedirect, "redirect=https://evil.example.com/phish", false),
		secvec.NewPayloadSample2x(secvec.ClassBenignCodeJS, "function initTable(el){return el.querySelector('table.select')||null;}", true),
		secvec.NewPayloadSample2x(secvec.ClassBenignNaturalText, "Monthly financial reconciliation report for Q4 operations.", false),
	}
	before := secvec.Evaluate(model, cal)
	tuned, err := model.CalibrateNeymanPearsonBiases(cal)
	if err != nil {
		t.Fatalf("CalibrateNeymanPearsonBiases: %v", err)
	}
	if tuned == model {
		t.Fatal("expected cloned model from CalibrateNeymanPearsonBiases")
	}
	after := secvec.Evaluate(tuned, cal)
	if after.BenignFP > before.BenignFP || after.HardNegFP > before.HardNegFP {
		t.Fatalf("Neyman-Pearson constraint violated: BenignFP %d -> %d, HardNegFP %d -> %d",
			before.BenignFP, after.BenignFP, before.HardNegFP, after.HardNegFP)
	}

	// Verify CoresetDedupThreshold returns inner threshold on confident interior and boundary threshold on gray zone
	vClean := secvec.EmbedPayload2xString("Monthly financial reconciliation report for Q4 operations.")
	pClean := tuned.PredictFast2x(vClean)
	if thr := secvec.CoresetDedupThreshold(pClean, vClean, 0.975, 0.999); thr != 0.975 {
		t.Fatalf("expected inner cos 0.975 on clean interior prose, got %.4f (atkProb=%.4f)", thr, pClean.AttackProb)
	}
	pGray := pClean
	pGray.AttackProb = 0.42
	if thr := secvec.CoresetDedupThreshold(pGray, vClean, 0.975, 0.999); thr != 0.999 {
		t.Fatalf("expected boundary cos 0.999 in gray zone AttackProb=0.42, got %.4f", thr)
	}
}
