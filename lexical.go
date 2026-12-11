package secvec

import (
	"errors"
	"math"
)

const lexicalBuckets = 1 << 14

// Each of up to 96 byte positions contributes two signed hashes per 3–5 gram.
// Long inputs are sampled across their entire length with deterministic stride.
type lexicalFeatures struct {
	index [96 * 6]uint16
	n     int
}

func lexicalHash(x uint64) uint64 {
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}

func (f *lexicalFeatures) collect(raw []byte) {
	f.n = 0
	if len(raw) < 3 {
		return
	}
	stride := 1 + (len(raw)-3)/96
	for i := 0; i <= len(raw)-3; i += stride {
		gram := uint64(1)
		for n := 0; n < 5 && n < len(raw)-i; n++ {
			b := asciiLowerLUT[raw[i+n]]
			if b == '\r' || b == '\n' || b == '\t' {
				b = ' '
			}
			gram = gram<<8 | uint64(b)
			if n < 2 {
				continue
			}
			for _, salt := range [...]uint64{0x9e3779b97f4a7c15, 0xd6e8feb86659fd93} {
				h := lexicalHash(gram + salt)
				f.index[f.n] = uint16(h&(lexicalBuckets-1)) | uint16(h>>63)<<15
				f.n++
			}
		}
	}
}

type quantizedLexical struct {
	classes int
	scale   float32
	weights []int8
}

func (q *quantizedLexical) ProjectResidualLogits(raw []byte, logits []float32) {
	var f lexicalFeatures
	f.collect(raw)
	if f.n == 0 {
		return
	}
	n := minInt(len(logits), q.classes)
	scale := q.scale / float32(math.Sqrt(float64(f.n)))
	for _, k := range f.index[:f.n] {
		off := int(k&(lexicalBuckets-1)) * q.classes
		w := scale
		if k>>15 != 0 {
			w = -w
		}
		for c, v := range q.weights[off : off+n] {
			logits[c] += w * float32(v)
		}
	}
}

// Fit a regularized diagonal Newton step on held-fixed neural + forest logits.
// The L1 proximal operator acts on each class, then group shrinkage acts on
// the entire bucket. Quantization happens only after fitting.
func fitLexicalResidual(m *Model, samples []Sample, ids map[string]int) (*quantizedLexical, error) {
	n, d := len(m.Classes), m.effectiveDim()
	g := make([]float32, lexicalBuckets*n)
	h := make([]float32, len(g))
	used := 0
	for i := range samples {
		s := &samples[i]
		y, ok := ids[s.Label]
		if !ok {
			continue
		}
		var f lexicalFeatures
		f.collect(s.RawPayload)
		if f.n == 0 {
			continue
		}
		used++
		var raw, unit, x PVec4x
		copy(raw[:d], s.inputVector())
		TierUnitInto(unit[:d], raw[:d])
		prepareMLPInputInto(x[:d], raw[:d], unit[:d], m.Space)
		var logits [64]float64
		m.DeepV3.forwardPureGo(x[:d], logits[:n])
		if m.TreeV3 != nil {
			m.TreeV3.addLogitsPureGo(x[:d], d, logits[:n])
		}
		var prob [64]float32
		softmaxIntoFloat32(prob[:n], logits[:n], float64(m.MLPTemp))
		norm := 1 / float32(math.Sqrt(float64(f.n)))
		weight := s.lossWeight()
		if s.IsHardNegative && !m.Classes[y].Meta.IsAttack {
			weight *= 2.5
		}
		var grad, curv [64]float32
		for c, p := range prob[:n] {
			grad[c] = -weight * norm * p
			curv[c] = weight * norm * norm * p * (1 - p)
		}
		grad[y] += weight * norm
		for _, k := range f.index[:f.n] {
			off := int(k&(lexicalBuckets-1)) * n
			sign := float32(1)
			if k>>15 != 0 {
				sign = -1
			}
			for c := 0; c < n; c++ {
				g[off+c] += sign * grad[c]
				h[off+c] += curv[c]
			}
		}
	}
	if used == 0 {
		return nil, errors.New("secvec: lexical training needs raw payload samples")
	}
	maxWeight := float64(0)
	for off := 0; off < len(g); off += n {
		var norm float64
		for c, v := range g[off : off+n] {
			a := math.Max(0, math.Abs(float64(v))-0.20)
			w := math.Copysign(a/float64(1+h[off+c]), float64(v))
			g[off+c] = float32(w)
			norm += w * w
		}
		if norm == 0 {
			continue
		}
		shrink := math.Max(0, 1-0.35/math.Sqrt(norm))
		for c, v := range g[off : off+n] {
			w := math.Max(-2, math.Min(2, float64(v)*shrink))
			g[off+c] = float32(w)
			maxWeight = math.Max(maxWeight, math.Abs(w))
		}
	}
	q := &quantizedLexical{classes: n, scale: 1, weights: make([]int8, len(g))}
	if maxWeight > 0 {
		q.scale = float32(maxWeight / 127)
		for i, v := range g {
			q.weights[i] = int8(math.Round(float64(v) / float64(q.scale)))
		}
	}
	return q, nil
}

// The log normalizers of the two heads are class-independent. Interpolating
// log posterior scores followed by one normalization therefore interpolates
// the temperature-scaled logits. Untrained incremental classes use prototypes.
func (m *Model) fuseLogits(raw []float32, payload []byte, maxSim float32, proto, out []float64, neuralClasses int) float32 {
	var prim, supp float32
	for d, v := range raw {
		switch {
		case (d >= DimPrimSQLDML && d <= DimPrimPromptInj) || d == DimReconScannerSignal || (d >= Dim2xSubSQLiUnionStack && d <= Dim2xFormatProtoAnomaly) || (d >= Dim2xMultiPrimConfirm && d <= Dim2xSubURLAuthorityRisk):
			prim = max(prim, v)
		case d == DimCrawlerBotSignal || d == DimBenignConfigSysSignal || (d >= Dim2xSuppressProse && d <= Dim2xSuppressCleanStruct):
			supp = max(supp, v)
		}
	}
	gate := 0.5 + 0.45*sigmoid64(2*float64(prim+supp-maxSim))
	var residual [64]float32
	if len(payload) > 0 && m.lexical != nil {
		// Built-in projector is monomorphic and can keep its outputs on stack.
		if q, ok := m.lexical.(*quantizedLexical); ok {
			q.ProjectResidualLogits(payload, residual[:neuralClasses])
		} else {
			addCustomResidual(m.lexical, payload, &residual, neuralClasses)
		}
	}
	var lexicalAttack float32
	gain := float32(1)
	if m.dampLexical {
		gain -= min(float32(1), max(float32(0), (supp-0.45)/0.40))
		if len(raw) == DimPVec && prim < 0.35 {
			gain *= 0.20
		}
	}
	for c, v := range residual[:neuralClasses] {
		if v > 0 && m.Classes[c].Meta.IsAttack && m.Classes[c].TrainedMLP {
			residual[c] *= gain
			lexicalAttack = max(lexicalAttack, residual[c])
		}
	}
	high := math.Inf(-1)
	for c, p := range proto {
		v := math.Log(math.Max(1e-30, p))
		if c < neuralClasses && m.Classes[c].TrainedMLP {
			v = (1-gate)*v + gate*(math.Log(math.Max(1e-30, out[c]))+float64(residual[c]))
		}
		out[c] = v
		high = math.Max(high, v)
	}
	var sum float64
	for c, v := range out {
		out[c] = math.Exp(v - high)
		sum += out[c]
	}
	for c := range out {
		out[c] /= sum
	}
	return lexicalAttack
}

func addCustomResidual(projector LexicalResidualProjector, raw []byte, out *[64]float32, n int) {
	var scratch [64]float32
	projector.ProjectResidualLogits(raw, scratch[:n])
	*out = scratch
}
