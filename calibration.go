package secvec

import (
	"errors"
	"fmt"
	"math"
)

// CalibrateAttackTemperature returns a copy whose neural temperature is selected by grid search on the binary
// Brier score on labeled validation examples. Predictions include the prototype mixture
// and the open-set decision. Supply a separate calibration set with both attack and benign
// traffic in proportions representative of deployment. Keep final evaluation data separate.
func (m *Model) CalibrateAttackTemperature(validation []Sample) (*Model, error) {
	if m == nil || (m.DeepV3 == nil && m.MLP == nil) {
		return nil, errors.New("secvec: temperature calibration requires a neural head")
	}
	attack := make(map[string]bool, len(m.Classes))
	for _, class := range m.Classes {
		attack[class.Meta.Name] = class.Meta.IsAttack
	}
	targets := make([]float64, len(validation))
	positives := 0
	for i := range validation {
		isAttack, ok := attack[validation[i].Label]
		if !ok {
			return nil, fmt.Errorf("secvec: unknown calibration label %q at sample %d", validation[i].Label, i)
		}
		v := validation[i].inputVector()
		for _, value := range v[:minInt(m.effectiveDim(), len(v))] {
			if math.IsNaN(float64(value)) || math.IsInf(float64(value), 0) {
				return nil, fmt.Errorf("secvec: non-finite calibration input at sample %d", i)
			}
		}
		if isAttack {
			positives++
			targets[i] = 1
		}
	}
	if positives == 0 || positives == len(validation) {
		return nil, errors.New("secvec: calibration needs attack and benign samples")
	}

	// The C inference slab captures the temperature. Build a private slab for each
	// candidate so scoring follows the same path as the returned model.
	loss := func(model *Model) float64 {
		var sum float64
		for i := range validation {
			p := model.PredictFastSlice(validation[i].inputVector())
			residual := float64(p.AttackProb) - targets[i]
			sum += residual * residual
		}
		return sum
	}
	probe := *m
	bestTemp, bestLoss := m.MLPTemp, loss(m)
	if math.IsNaN(bestLoss) || math.IsInf(bestLoss, 0) {
		return nil, errors.New("secvec: non-finite calibration score")
	}
	for _, temp := range [...]float32{0.35, 0.5, 0.65, 0.8, 1.0, 1.25, 1.6, 2.0, 2.5, 3.2, 4.0} {
		if temp == m.MLPTemp {
			continue
		}
		probe.MLPTemp = temp
		probe.cFast = buildCFastModel(&probe)
		if score := loss(&probe); score < bestLoss {
			bestLoss, bestTemp = score, temp
		}
	}
	probe.MLPTemp = bestTemp
	return probe.Clone(), nil
}
