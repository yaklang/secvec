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

func lexicalKey(x uint64) uint16 {
	h := lexicalHash(x)
	return uint16(h&(lexicalBuckets-1)) | uint16(h>>63)<<15
}

// If all five bytes are present, shifting the leading marker along with
// the window yields the same prefixes as appending one byte at a time.
func (f *lexicalFeatures) addWindow(window uint64) {
	const a, b = 0x9e3779b97f4a7c15, 0xd6e8feb86659fd93
	x := uint64(1)<<40 | window&((1<<40)-1)
	keys := f.index[f.n : f.n+6]
	keys[0], keys[1] = lexicalKey((x>>16)+a), lexicalKey((x>>16)+b)
	keys[2], keys[3] = lexicalKey((x>>8)+a), lexicalKey((x>>8)+b)
	keys[4], keys[5] = lexicalKey(x+a), lexicalKey(x+b)
	f.n += 6
}

func (f *lexicalFeatures) addPair(gram uint64) {
	const a, b = 0x9e3779b97f4a7c15, 0xd6e8feb86659fd93
	f.index[f.n], f.index[f.n+1] = lexicalKey(gram+a), lexicalKey(gram+b)
	f.n += 2
}

func lexicalPrefix(raw []byte) uint64 {
	_ = raw[2]
	return uint64(lexicalByte[raw[0]])<<16 | uint64(lexicalByte[raw[1]])<<8 | uint64(lexicalByte[raw[2]])
}

func (f *lexicalFeatures) collect(raw []byte) {
	f.n = 0
	if len(raw) < 3 {
		return
	}
	window := lexicalPrefix(raw)
	if len(raw) >= 99 {
		// Positions 0,2,...,62. After position 62, the low three bytes
		// are already the prefix of the next sample at position 64.
		for i := 3; i < 67; i += 2 {
			window = window<<16 | uint64(lexicalByte[raw[i]])<<8 | uint64(lexicalByte[raw[i+1]])
			f.addWindow(window)
		}
		raw = raw[64:]
		if stride := 1 + (len(raw)-3)/64; stride > 1 {
			// Wide strides can skip bytes entirely. Read only sampled positions.
			// 64*stride > len(raw)-3 bounds this loop to 64 samples.
			for i := 0; i <= len(raw)-3; i += stride {
				if i != 0 {
					window = lexicalPrefix(raw[i:])
				}
				if i+4 >= len(raw) {
					x := uint64(1)<<24 | window&0xffffff
					f.addPair(x)
					if len(raw)-i == 4 {
						f.addPair(x<<8 | uint64(lexicalByte[raw[i+3]]))
					}
					break
				}
				f.addWindow(window<<16 | uint64(lexicalByte[raw[i+3]])<<8 | uint64(lexicalByte[raw[i+4]]))
			}
			return
		}
	}
	// Dense positions use each folded byte once, including the short tails.
	if len(raw) > 3 {
		window = window<<8 | uint64(lexicalByte[raw[3]])
		for _, b := range raw[4:] {
			window = window<<8 | uint64(lexicalByte[b])
			f.addWindow(window)
		}
		x := uint64(1)<<32 | window&0xffffffff
		f.addPair(x >> 8)
		f.addPair(x)
	}
	f.addPair(uint64(1)<<24 | window&0xffffff)
}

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
func (s *lexicalRows) project(raw []byte, scale float32, out *[64]float32) {
	var f lexicalFeatures
	f.collect(raw)
	if f.n == 0 {
		return
	}
	scale /= float32(math.Sqrt(float64(f.n)))
	// Scale by every feature, then compact the nonempty rows stably.
	// The built-in head starts at +0 and the model admits only finite,
	// bounded scales. Empty rows therefore contribute exactly zero.
	kept := f.n
	if used := s.used; used != nil && kept >= 12 {
		kept = 0
		for _, k := range f.index[:f.n] {
			f.index[kept] = k
			kept += int(used[k&(lexicalBuckets-1)])
		}
	}
	for _, k := range f.index[:kept] {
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
		if q.sparse != nil && n >= q.classes {
			q.sparse.project(payload, q.scale, residual)
			return
		}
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
