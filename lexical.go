package secvec

import (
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
	last := len(raw) - 3
	addPos := func(i int) {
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
	if last < 96 {
		for i := 0; i <= last; i++ {
			addPos(i)
		}
		return
	}
	for k := 0; k < 32; k++ {
		addPos(k * 2)
	}
	stride := 1 + (last-64)/64
	for i, k := 64, 0; i <= last && k < 64; i, k = i+stride, k+1 {
		addPos(i)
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

// Project once, before applying the head-dependent gate. The same unscaled
// residual can then be fused with the reference heads on a numerical tie.
func (m *Model) projectLexical(payload []byte, residual *[64]float32, n int) {
	if len(payload) == 0 || m.lexical == nil {
		return
	}
	if q, ok := m.lexical.(*quantizedLexical); ok {
		q.ProjectResidualLogits(payload, residual[:n])
	} else {
		addCustomResidual(m.lexical, payload, residual, n)
	}
}

// Convert the pure-Go head buffers in place before applying the lexical residual.
func (m *Model) fuseLogits(raw []float32, residual *[64]float32, maxSim float32, proto, out []float64, neuralClasses int) float32 {
	for c, p := range proto {
		proto[c] = math.Log(math.Max(1e-30, p))
	}
	for c, p := range out[:neuralClasses] {
		out[c] = math.Log(math.Max(1e-30, p))
	}
	return m.fuseLogProbabilities(raw, residual, maxSim, proto, out, neuralClasses)
}

// The log normalizers of the two heads are class-independent. Interpolating
// log posterior scores followed by one normalization therefore interpolates
// the temperature-scaled logits. Untrained incremental classes use prototypes.
func (m *Model) fuseLogProbabilities(raw []float32, residual *[64]float32, maxSim float32, logProto, out []float64, neuralClasses int) float32 {
	gate, gain := m.lexicalGate(raw, maxSim)
	prefixScale := float32(1)
	if m.dampLexical && len(raw) == DimPVec {
		var prim float32
		for d, v := range raw {
			if (d >= DimPrimSQLDML && d <= DimPrimPromptInj) || d == DimReconScannerSignal {
				prim = max(prim, v)
			}
		}
		if prim < 0.35 {
			prefixScale = 0.08
		} else {
			prefixScale = 0.18
		}
	}
	var lexicalAttack float32
	high := -math.MaxFloat64
	for c, v := range logProto {
		if c < neuralClasses && m.Classes[c].TrainedMLP {
			delta := residual[c]
			if delta > 0 && m.Classes[c].Meta.IsAttack {
				delta *= gain
				lexicalAttack = max(lexicalAttack, delta)
			} else {
				delta *= prefixScale
			}
			v = (1-gate)*v + gate*(out[c]+float64(delta))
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

func (m *Model) lexicalGate(raw []float32, maxSim float32) (float64, float32) {
	var prim, supp, codeSupp float32
	for d, v := range raw {
		switch {
		case (d >= DimPrimSQLDML && d <= DimPrimPromptInj) || d == DimReconScannerSignal || (d >= Dim2xSubSQLiUnionStack && d <= Dim2xFormatProtoAnomaly) || (d >= Dim2xMultiPrimConfirm && d <= Dim2xSubURLAuthorityRisk):
			prim = max(prim, v)
		case d == DimCrawlerBotSignal || d == DimBenignConfigSysSignal || (d >= Dim2xSuppressMinifiedJS && d <= Dim2xSuppressArticleHTML):
			supp = max(supp, v)
			codeSupp = max(codeSupp, v)
		case d == Dim2xSuppressProse || d == Dim2xSuppressSafeURI || d == Dim2xSuppressCleanStruct:
			supp = max(supp, v)
		}
	}
	gate := 0.5 + 0.45*sigmoid64(2*float64(prim+supp-maxSim))
	gain := float32(1)
	prefixScale := float32(1)
	if m.dampLexical {
		gain -= min(float32(1), max(float32(0), (codeSupp-0.45)/0.40))
		if len(raw) == DimPVec {
			if prim < 0.35 {
				prefixScale = 0.08
			} else {
				prefixScale = 0.18
			}
			gain *= prefixScale
		}
	}
	return gate, gain
}
