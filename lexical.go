package secvec

import (
	"errors"
	"math"

	"github.com/yaklang/secvec/vecplan"
)

const lexicalBuckets = vecplan.LexicalBuckets

type quantizedLexical struct {
	classes int
	scale   float32
	weights []int8
	sparse  *lexicalRows
}

type lexicalEntry struct {
	column uint8
	value  int8
}

// A bucket holds four (column, signed weight) pairs. Longer rows keep
// two pairs and replace the upper word with a 24-bit offset and an
// 8-bit length. Even the full table has only 16384 * 64 elements.
type lexicalRow uint64

const lexicalTail lexicalRow = 1 << 6 // above the first six-bit class index

type lexicalRows struct {
	rows [lexicalBuckets]lexicalRow
	used *[lexicalBuckets]uint8
	tail []lexicalEntry
}

// Build a read-only index after fitting or decoding. The original weights
// remain the source for serialization, native inference and partial widths.
// Skip narrow or dense tables to bound the extra per-model memory.
func (q *quantizedLexical) indexRows() {
	q.sparse = nil
	if q.classes < 16 || q.classes > 64 || !(q.scale > 0 && q.scale < math.MaxFloat32/(128*24)) {
		return
	}
	count, overflow, empty := 0, 0, 0
	for i := 0; i < len(q.weights); i += q.classes {
		n := 0
		for _, v := range q.weights[i : i+q.classes] {
			if v != 0 {
				n++
			}
		}
		count += n
		if n == 0 {
			empty++
		}
		if n > 4 {
			overflow += n - 2
		}
	}
	if count > len(q.weights)/8 {
		return
	}

	s := &lexicalRows{tail: make([]lexicalEntry, 0, overflow)}
	if empty >= lexicalBuckets/4 {
		s.used = new([lexicalBuckets]uint8)
	}
	var entries [64]lexicalEntry
	for i := range s.rows {
		n := 0
		for c, v := range q.weights[i*q.classes : (i+1)*q.classes] {
			if v != 0 {
				entries[n] = lexicalEntry{uint8(c), v}
				n++
			}
		}
		var row lexicalRow
		if n > 4 {
			row = lexicalTail | lexicalRow(len(s.tail))<<32 | lexicalRow(n-2)<<56
			s.tail = append(s.tail, entries[2:n]...)
			n = 2
		} else {
			// Spread the zero padding across independent accumulators.
			for j := n; j < 4; j++ {
				row |= lexicalRow(j) << (16 * j)
			}
		}
		for j, e := range entries[:n] {
			row |= (lexicalRow(e.column) | lexicalRow(uint8(e.value))<<8) << (16 * j)
		}
		s.rows[i] = row
		if s.used != nil && n != 0 {
			s.used[i] = 1
		}
	}
	q.sparse = s
}

// The built-in head starts with a zero residual. Skip only zero weights,
// preserving the order of every signed feature, including repeated buckets.
func (s *lexicalRows) project(f *vecplan.LexicalKeys, scale float32, out *[64]float32) {
	if f.Count == 0 {
		return
	}
	scale /= float32(math.Sqrt(float64(f.Count)))
	// Scale by every feature, then compact the nonempty rows stably.
	// The built-in head starts at +0 and the model admits only finite,
	// bounded scales. Empty rows therefore contribute exactly zero.
	kept := f.Count
	if used := s.used; used != nil && kept >= 12 {
		kept = 0
		for _, k := range f.Index[:f.Count] {
			f.Index[kept] = k
			kept += int(used[k&(lexicalBuckets-1)])
		}
	}
	for _, k := range f.Index[:kept] {
		i := int(k & (lexicalBuckets - 1))
		w := math.Float32frombits(math.Float32bits(scale) ^ uint32(k&0x8000)<<16)

		row := s.rows[i]
		out[row&63] += w * float32(int8(row>>8))
		out[row>>16&63] += w * float32(int8(row>>24))
		if row&lexicalTail == 0 {
			out[row>>32&63] += w * float32(int8(row>>40))
			out[row>>48&63] += w * float32(int8(row>>56))
		} else {
			start := int(row >> 32 & 0xffffff)
			for _, e := range s.tail[start : start+int(row>>56)] {
				out[e.column&63] += w * float32(e.value)
			}
		}

	}
}

func (q *quantizedLexical) ProjectResidualLogits(raw []byte, logits []float32) {
	var f vecplan.LexicalKeys
	f.Collect(raw)
	q.addDense(&f, logits)
}
func (q *quantizedLexical) addDense(f *vecplan.LexicalKeys, logits []float32) {
	if f.Count == 0 {
		return
	}
	n := minInt(len(logits), q.classes)
	scale := q.scale / float32(math.Sqrt(float64(f.Count)))
	for _, k := range f.Index[:f.Count] {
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
		var keys vecplan.LexicalKeys
		keys.Collect(payload)
		q.add(&keys, residual, n)
	} else {
		addCustomResidual(m.lexical, payload, residual, n)
	}
}

// The key buffer belongs to this projection, so a sparse table can
// compact unused rows in place. No byte spelling enters the accumulator.
func (q *quantizedLexical) add(f *vecplan.LexicalKeys, residual *[64]float32, n int) {
	if q.sparse != nil && n >= q.classes {
		q.sparse.project(f, q.scale, residual)
		return
	}
	q.addDense(f, residual[:n])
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

// LexicalProjector is a detached, read-only residual table. It projects
// committed keys only. The original weight order is retained for exact
// dense comparisons and for partial class widths.
type LexicalProjector struct{ table quantizedLexical }

// LexicalLayout explains the compiled storage without exposing its arrays.
type LexicalLayout struct {
	Classes, TailEntries int
	Sparse, SkipsEmpty   bool
}

// CompileLexicalProjector owns a copy of the bucket-major signed table.
func CompileLexicalProjector(classes int, scale float32, weights []int8) (*LexicalProjector, error) {
	if classes < 1 || classes > 64 || len(weights) != classes*lexicalBuckets || !(scale > 0 && scale < math.MaxFloat32/(128*24)) {
		return nil, errors.New("secvec: invalid lexical projection layout")
	}
	p := &LexicalProjector{quantizedLexical{classes: classes, scale: scale, weights: append([]int8(nil), weights...)}}
	p.table.indexRows()
	return p, nil
}

func (p *LexicalProjector) Layout() (r LexicalLayout) {
	if p == nil {
		return
	}
	r.Classes = p.table.classes
	if q := p.table.sparse; q != nil {
		r.Sparse = true
		r.SkipsEmpty = q.used != nil
		r.TailEntries = len(q.tail)
	}
	return
}

// Project uses the same row selection as model inference. It leaves
// keys reusable, including when an indexed table compacts empty rows.
// The result is a residual, not a probability.
func (p *LexicalProjector) Project(keys *vecplan.LexicalKeys, n int) (out [64]float32, ok bool) {
	if p == nil || p.table.classes == 0 || keys == nil || keys.Count < 0 || keys.Count > len(keys.Index) || n < 0 || n > len(out) {
		return
	}
	f := *keys
	p.table.add(&f, &out, n)
	return out, true
}

// Dense computes the original class-column sum for independent checks.
func (p *LexicalProjector) Dense(keys *vecplan.LexicalKeys, n int) (out [64]float32, ok bool) {
	if p == nil || p.table.classes == 0 || keys == nil || keys.Count < 0 || keys.Count > len(keys.Index) || n < 0 || n > len(out) {
		return
	}
	p.table.addDense(keys, out[:n])
	return out, true
}

// ProjectResidualLogits implements LexicalResidualProjector. The feature
// extraction uses the same bounded gram plan as the serving path.
func (p *LexicalProjector) ProjectResidualLogits(raw []byte, out []float32) {
	if p != nil && p.table.classes > 0 {
		p.table.ProjectResidualLogits(raw, out)
	}
}

// FitLexicalProjector fits a detached residual head on supplied training
// samples. The source model is not modified.
func FitLexicalProjector(m *Model, training []Sample) (*LexicalProjector, error) {
	if m == nil || len(training) == 0 {
		return nil, errors.New("secvec: missing lexical training data")
	}
	ids := make(map[string]int, len(m.Classes))
	for i, c := range m.Classes {
		ids[c.Meta.Name] = i
	}
	q, err := fitLexicalResidual(m, training, ids)
	if err != nil {
		return nil, err
	}
	return &LexicalProjector{table: *q}, nil
}

// LexicalConfig is the calibration attached to a payload head. Optional
// calibration slices are copied and validated with the model codec.
type LexicalConfig struct {
	Projector                                                     LexicalResidualProjector
	Damping                                                       bool
	PrefixTemperature, VectorTemperature, PrefixVectorTemperature float32
	PrefixBias, VectorBias, PrefixVectorBias                      []float32
}

// WithLexical compiles an independent model snapshot. A user-defined
// projector is retained by reference and must be safe for concurrent use.
func (m *Model) WithLexical(c LexicalConfig) (*Model, error) {
	if m == nil || len(m.Classes) == 0 {
		return nil, errInvalidModelFile
	}
	v := *m
	var head LexicalResidualProjector = c.Projector
	if q, ok := c.Projector.(*LexicalProjector); ok {
		if q == nil || q.table.classes <= 0 || q.table.classes > len(m.Classes) {
			return nil, errInvalidModelFile
		}
		head = &q.table
	}
	h := modelExtensionHeader{LogitFusion: true, DampLexical: c.Damping, BoundedSuppression: m.boundedSuppression, CoherentCalibration: m.coherentCalibration,
		PrefixTemp: m.prefixTemp, PrefixBias: m.prefixBias, VectorCal: m.vectorCal, PrefixVectorCal: m.prefixVectorCal}
	if c.PrefixTemperature != 0 || len(c.PrefixBias) != 0 {
		h.PrefixTemp = c.PrefixTemperature
		h.PrefixBias = c.PrefixBias
	}
	if c.VectorTemperature != 0 || len(c.VectorBias) != 0 {
		h.VectorCal = &neuralCalibration{Temp: c.VectorTemperature, Bias: c.VectorBias}
	}
	if c.PrefixVectorTemperature != 0 || len(c.PrefixVectorBias) != 0 {
		h.PrefixVectorCal = &neuralCalibration{Temp: c.PrefixVectorTemperature, Bias: c.PrefixVectorBias}
	}
	if err := v.applyExtensionHeader(h, modelFormatVersionV3); err != nil {
		return nil, err
	}
	v.lexical = head
	return v.Clone(), nil
}

// LexicalState describes active calibrations without returning weight arrays.
type LexicalState struct {
	Active, LogitFusion, Damping, VectorCalibrated bool
	VectorTemperature                              float32
}

func (m *Model) LexicalState() (s LexicalState) {
	if m == nil {
		return
	}
	s.Active = m.lexical != nil
	s.LogitFusion, s.Damping = m.logitFusion, m.dampLexical
	if c := m.vectorCal; c != nil {
		s.VectorCalibrated = true
		s.VectorTemperature = c.Temp
	}
	return
}

// ProjectResidual returns the class residual produced for a single head.
func (m *Model) ProjectResidual(payload []byte) (v [64]float32) {
	if m != nil {
		m.projectLexical(payload, &v, min(len(m.Classes), len(v)))
	}
	return
}

// FuseResidual combines two independent probability vectors with the
// lexical residual. It copies both vectors before converting to log space.
func (m *Model) FuseResidual(input []float32, payload []byte, maxSim float32, proto, net []float64, projector LexicalResidualProjector, damped bool) ([]float64, bool) {
	if m == nil || len(m.Classes) == 0 || len(m.Classes) > 64 || len(proto) != len(m.Classes) || len(net) != len(m.Classes) || len(input) != DimPVec && len(input) != DimPVec2x && len(input) != DimPVec4x {
		return nil, false
	}
	head := *m
	head.lexical = projector
	head.dampLexical = damped
	logits := head.ProjectResidual(payload)
	out := append([]float64(nil), net...)
	head.fuseLogits(input, &logits, maxSim, append([]float64(nil), proto...), out, len(net))
	return out, true
}

// LexicalHead returns a read-only view of a built-in table. Custom
// projectors remain owned by the caller and are not exposed.
func (m *Model) LexicalHead() (*LexicalProjector, bool) {
	if m == nil {
		return nil, false
	}
	q, ok := m.lexical.(*quantizedLexical)
	if !ok || q == nil {
		return nil, false
	}
	return &LexicalProjector{table: *q}, true
}
