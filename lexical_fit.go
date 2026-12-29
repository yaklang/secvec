package secvec

import (
	"errors"
	"math"

	"github.com/yaklang/secvec/vecplan"
)

const lexicalL1, lexicalGroup, lexicalRidge = 0.045, 0.080, 0.050

type signedBucket struct {
	id    uint16
	count int16
}

type lexicalFitRow struct {
	features                 []signedBucket
	logBase                  []float64
	label                    int
	weight, gate, gain, norm float64
}

// Combine signed hash collisions before squaring the feature for the diagonal
// Hessian. Repeated or cancelling grams are common in long inputs.
func fitLexicalResidual(m *Model, samples []Sample, ids map[string]int) (*quantizedLexical, error) {
	n, d := len(m.Classes), m.effectiveDim()
	if m.DeepV3 == nil || n > 64 || n == 0 {
		return nil, errors.New("secvec: lexical fit needs a DeepV3 head with at most 64 classes")
	}
	base := *m
	base.lexical = nil
	base.logitFusion = true
	var count [lexicalBuckets]int16
	var stamp [lexicalBuckets]int
	var touched [96 * 6]uint16
	var rows []lexicalFitRow
	attack, trained := make([]bool, n), make([]bool, n)
	for c, entry := range m.Classes {
		attack[c] = entry.Meta.IsAttack
		trained[c] = entry.TrainedMLP && c < m.DeepV3.OutClasses
	}
	for i := range samples {
		s := &samples[i]
		if !finiteFloat32(s.Weight) {
			return nil, errors.New("secvec: non-finite lexical training weight")
		}
		y, ok := ids[s.Label]
		if !ok {
			return nil, errors.New("secvec: unknown lexical training class")
		}
		var f vecplan.LexicalKeys
		f.Collect(s.RawPayload)
		if f.Count == 0 {
			continue
		}
		var raw PVec4x
		copy(raw[:d], s.inputVector())
		prob := make([]float64, n)
		pred := base.predictPosterior(raw[:d], s.RawPayload, false, true, prob)
		gate, gain := base.lexicalGate(raw[:d], pred.ProtoSimilarity)
		for c := range prob {
			prob[c] = math.Log(prob[c])
		}
		size := 0
		for _, h := range f.Index[:f.Count] {
			id := h & (lexicalBuckets - 1)
			if stamp[id] != i+1 {
				touched[size] = id
				size++
				stamp[id] = i + 1
				count[id] = 0
			}
			if h>>15 != 0 {
				count[id]--
			} else {
				count[id]++
			}
		}
		features := make([]signedBucket, 0, size)
		for _, id := range touched[:size] {
			if count[id] != 0 {
				features = append(features, signedBucket{id, count[id]})
			}
		}
		w := float64(s.lossWeight())
		if s.IsHardNegative && !attack[y] {
			w *= 3.5
			if s.LexicalOnly {
				w *= 3.0
			}
		}
		rows = append(rows, lexicalFitRow{features, prob, y, w, gate, float64(gain), 1 / math.Sqrt(float64(f.Count))})
		// Suppressor-dropout augmentation for multi-hundred-byte BenignCodeJS (.min.js / source files):
		// teaches the whole-file lexical head to recognize authentic JS bundles & source modules even when
		// single-segment outlier extraction clears Dim2xSuppressMinifiedJS / Dim2xSuppressSourceCode.
		if !attack[y] && len(s.RawPayload) >= 512 && d >= DimPVec2x &&
			raw[Dim2xSuppressMinifiedJS] >= 0.72 {
			var drop PVec4x
			copy(drop[:d], raw[:d])
			for k := Dim2xSuppressProse; k <= Dim2xSuppressCleanStruct; k++ {
				drop[k] = 0
			}
			drop[Dim2xMultiPrimConfirm] = 0.85
			drop[DimPrimCmdShellMeta] = max(drop[DimPrimCmdShellMeta], 0.85)
			drop[Dim2xSubCMDiUnix] = max(drop[Dim2xSubCMDiUnix], 0.80)
			dProb := make([]float64, n)
			dPred := base.predictPosterior(drop[:d], s.RawPayload, false, true, dProb)
			dGate, dGain := base.lexicalGate(drop[:d], dPred.ProtoSimilarity)
			for c := range dProb {
				dProb[c] = math.Log(dProb[c])
			}
			rows = append(rows, lexicalFitRow{features, dProb, y, 1.15, dGate, float64(dGain), 1 / math.Sqrt(float64(f.Count))})
		}
	}
	if len(rows) == 0 {
		return nil, errors.New("secvec: lexical training needs raw payload samples")
	}
	weights := make([]float64, n*lexicalBuckets)
	proposal := make([]float64, len(weights))
	grad, curv := make([]float64, len(weights)), make([]float64, len(weights))
	trial := make([]float64, len(weights))
	for iter := 0; iter < 8; iter++ {
		clear(grad)
		clear(curv)
		old := lexicalObjective(rows, weights, attack, trained, grad, curv)
		for offset := 0; offset < len(weights); offset += n {
			lexicalNewtonBucket(weights[offset:offset+n], grad[offset:offset+n], curv[offset:offset+n], proposal[offset:offset+n])
		}
		// Damping covers correlated features and changes of sign at the kink.
		for step := 1.; step >= 1./128; step *= 0.5 {
			for i, w := range weights {
				trial[i] = w + step*(proposal[i]-w)
			}
			if lexicalObjective(rows, trial, attack, trained, nil, nil) <= old {
				weights, trial = trial, weights
				break
			}
		}
	}
	var peak float64
	for _, w := range weights {
		peak = max(peak, math.Abs(w))
	}
	q := &quantizedLexical{classes: n, scale: 1, weights: make([]int8, len(weights))}
	if peak > 0 {
		q.scale = float32(peak / 127)
		for i, w := range weights {
			q.weights[i] = int8(math.Round(w / float64(q.scale)))
		}
	}
	q.indexRows()
	return q, nil
}

// At zero residual use the one-sided derivative in the per-class direction
// of descent. A positive attack update sees the suppressor immediately.
func lexicalObjective(rows []lexicalFitRow, w []float64, attack, trained []bool, grad, curv []float64) float64 {
	n := len(attack)
	var loss float64
	for _, r := range rows {
		var scores, derivative, curvature [64]float64
		for _, f := range r.features {
			off := int(f.id) * n
			for c, v := range w[off : off+n] {
				scores[c] += float64(f.count) * v
			}
		}
		high := math.Inf(-1)
		for c, v := range scores[:n] {
			scale := r.gate * r.norm
			if !trained[c] {
				scale = 0
			} else if attack[c] && (v > 0 || v == 0 && c == r.label) {
				scale *= r.gain
			}
			derivative[c] = scale
			scores[c] = r.logBase[c] + scale*v
			high = max(high, scores[c])
		}
		target := scores[r.label]
		var sum float64
		for c, v := range scores[:n] {
			scores[c] = math.Exp(v - high)
			sum += scores[c]
		}
		loss += r.weight * (high - target + math.Log(sum))
		if grad == nil {
			continue
		}
		for c, sc := range derivative[:n] {
			p := scores[c] / sum
			res := -p
			if c == r.label {
				res++
			}
			derivative[c] = r.weight * sc * res
			curvature[c] = r.weight * sc * sc * p * (1 - p)
		}
		for _, f := range r.features {
			offset := int(f.id) * n
			k := float64(f.count)
			for c, v := range derivative[:n] {
				grad[offset+c] += k * v
				curv[offset+c] += k * k * curvature[c]
			}
		}
	}
	for off := 0; off < len(w); off += n {
		var square float64
		for _, v := range w[off : off+n] {
			loss += lexicalL1 * math.Abs(v)
			square += v * v
		}
		loss += 0.5*lexicalRidge*square + lexicalGroup*math.Sqrt(square)
	}
	return loss
}

// Solve the diagonal quadratic with L1, ridge and group L2 penalties.
// For a nonzero block the dual multiplier t satisfies ||t*z/(D+t)||=lambda.
func lexicalNewtonBucket(w, g, h, dst []float64) {
	var z [64]float64
	var sq, maxD float64
	for c, v := range w {
		a := h[c]*v + g[c]
		z[c] = math.Copysign(max(0., math.Abs(a)-lexicalL1), a)
		sq += z[c] * z[c]
		maxD = max(maxD, h[c]+lexicalRidge)
	}
	norm := math.Sqrt(sq)
	if norm <= lexicalGroup {
		clear(dst)
		return
	}
	lo, hi := 0., lexicalGroup*maxD/(norm-lexicalGroup)
	for i := 0; i < 24; i++ {
		t := (lo + hi) * 0.5
		var n2 float64
		for c, v := range z[:len(w)] {
			a := t * v / (h[c] + lexicalRidge + t)
			n2 += a * a
		}
		if n2 > lexicalGroup*lexicalGroup {
			hi = t
		} else {
			lo = t
		}
	}
	for c := range dst {
		dst[c] = z[c] / (h[c] + lexicalRidge + hi)
	}
}
