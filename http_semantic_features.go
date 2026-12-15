//go:build minirehs_regions

package secvec

import (
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
)

// SVHSRF01 uses wire and raw transitions [0:104], field context
// [104:136], position [136:161], interpretation comparisons [161:191],
// request [191:319], local contrasts [319:358] and peer context
// [358:393]. Seven padding coordinates are reserved.
const httpSemanticFeatures = 393

type httpSemanticVector [400]float32

func (s *httpSemanticSlot) project(w *HTTPRegionWorkspace, v *HTTPRegion, m *PayloadSemanticRankModel) {
	x := &s.vector
	copy(x[:88], v.Vector[:88])
	projection := w.semantic.projection
	hypothesis := s.syntax.value.FieldHypothesis
	if projection&httpNeedsTeacher != 0 || projection&httpNeedsSequence != 0 && w.semantic.values != nil {
		// FieldVector 48:80 contains the raw sequence block. Reading its
		// second half saves a second statistics pass over the same field.
		copy(x[88:104], s.parts[0].x[64:80])
	}
	if projection&httpNeedsTeacher != 0 {
		s.contrasts(x[161:191], m, hypothesis)
	}
	if projection&httpNeedsContext == 0 {
		return
	}
	copy(x[104:136], v.Vector[88:120])
	a := &w.views.fields[v.Index]
	clear(x[136:161])
	x[136+locationIndex(v.Location)] = 1
	kind := traceContainer(v.Location, a.container)
	for k, label := range [...]string{"form", "json", "multipart", "rpc", "opaque"} {
		x[141+k] = httpBit(kind == label)
	}
	x[146] = 1 // Only separate values qualify.
	role := w.positionRole(v.Location, a)
	for k, label := range [...]string{"filename", "file_content", "rpc_field"} {
		x[149+k] = httpBit(role == label)
	}
	for k, b := range [...]bool{a.unstable, a.residual, a.invalidEscapes != 0, a.fastScalar, a.identifier, a.formPlus, a.filename, a.component != httpValueOnly, hypothesis} {
		x[152+k] = httpBit(b)
	}
	copy(x[191:319], w.global[:])
	for i := 0; i < 39; i++ {
		j := i + 24
		if i >= 32 {
			j = i - 32 + 81
		} else if i >= 16 {
			j = i - 16 + 60
		}
		x[319+i] = w.global[j] - x[j]
	}
}

func (s *httpSemanticSlot) contrasts(dst []float32, m *PayloadSemanticRankModel, hypothesis bool) {
	var score [len(payloadReadings{})][2]float32
	var input semanticInput
	raw, declared := s.parts[0], s.part(s.declared)
	mask := s.mask()
	var changed int
	for j, p := range s.parts {
		if mask&(1<<j) == 0 {
			continue
		}
		if s.shared&(1<<j) != 0 {
			score[j] = score[0]
			continue
		}
		if p.changes != 0 {
			changed++
		}
		if j != 0 && p.x == raw.x && p.grams == raw.grams {
			score[j] = score[0]
			continue
		}
		copy(input.values[:semanticWidth], p.x[:])
		if m.needsKeys {
			input.keys.encode(p.x[:])
		}
		structure, first := m.semantics(&input)
		joint := m.support(&input, &p.grams, first)
		score[j] = [2]float32{float32(structure), float32(joint)}
	}
	// Score families stay separate. Maxima are coordinate-wise context,
	// never attributed as an individual reading or a concrete witness.
	for k := 0; k < 2; k++ {
		wire, primary := score[0][k], score[s.declared][k]
		lo, hi, last := float32(40), float32(-40), float32(-40)
		for i, p := range score {
			if mask&(1<<i) == 0 {
				continue
			}
			lo, hi = min(lo, p[k]), max(hi, p[k])
			if s.terminal&(1<<i) != 0 {
				last = max(last, p[k])
			}
		}
		if s.terminal == 0 {
			last = primary
		}
		dst[k], dst[2+k], dst[4+k], dst[6+k], dst[8+k] = wire, primary, last, hi, lo
		dst[10+k], dst[12+k], dst[14+k] = primary-wire, hi-lo, last-primary
	}
	dst[16], dst[17] = dst[0]-dst[1], dst[2]-dst[3]
	dst[18], dst[19], dst[20] = httpBit(declared.language != 0), httpBit(raw.language != 0), httpBit(declared.language != raw.language)
	n := float32(max(1, raw.bytes))
	dst[21], dst[22] = float32(declared.bytes)/n, float32(declared.changes)/n
	dst[23], dst[24], dst[25] = float32(changed), float32(bits.OnesCount8(uint8(s.terminal))), 1
	dst[26], dst[27], dst[28], dst[29] = httpBit(s.declared == ragel.FieldIdentity), httpBit(s.declared == ragel.FieldPercent), httpBit(s.declared == ragel.FieldJSONString), httpBit(hypothesis)
}

type httpSemanticPeers struct {
	peak, sum [11]float32
	seen      bool
}

func (x *httpSemanticVector) strength() [11]float32 {
	var wire PVec2x
	copy(wire[:88], x[:88])
	pack := wire[Dim2xEvasionPackerObfusc]
	wire[Dim2xEvasionPackerObfusc] = 0
	return [11]float32{x[161], x[162], x[163], x[164], x[167], x[168], maxPayloadAttackPrim(&wire), pack, x[128], x[129], x[134]}
}

func (a *httpSemanticPeers) add(x *httpSemanticVector) {
	for i, v := range x.strength() {
		a.sum[i] += v
		if !a.seen || v > a.peak[i] {
			a.peak[i] = v
		}
	}
	a.seen = true
}

func (a *httpSemanticPeers) finish(x *httpSemanticVector, n, k int) {
	x[358], x[359] = float32(n), float32(k-n)
	for i, v := range x.strength() {
		x[360+i] = a.peak[i]
		x[371+i] = float32(float64(a.sum[i]) / float64(n))
		x[382+i] = a.peak[i] - v
	}
}
