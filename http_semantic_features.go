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

// HTTPSemanticWidth is the number of active coordinates in SVHSRF01.
const HTTPSemanticWidth = httpSemanticFeatures

// HTTPSemanticVector preserves the seven reserved trailing coordinates.
type HTTPSemanticVector [400]float32
type httpSemanticVector = HTTPSemanticVector

// Each input is a value, never a reference to a slot, decoder or message.
// The teacher runs once per distinct interpretation. The projection below
// only receives its margins and the accompanying counts.
type semanticMeasurements struct {
	sequence                       [16]float32
	score                          [len(payloadReadings{})][2]float32
	rawBytes, declaredBytes, edits uint32
	rawLanguage, declaredLanguage  ragel.SyntaxLanguage
	modes, terminal                ragel.FieldSet
	declared                       ragel.FieldEncoding
	changed                        int
	location                       ParamLocation
	container, role                string
	flags                          [9]bool
}

func (in *semanticMeasurements) observe(w *HTTPRegionWorkspace, v *HTTPRegion, s *httpSemanticSlot, teacher *PayloadSemanticRankModel) {
	mode := w.semantic.projection
	if mode&httpNeedsSequence != 0 {
		if mode&httpNeedsTeacher != 0 || w.semantic.values != nil {
			copy(in.sequence[:], s.parts[0].x[64:80])
		} else {
			in.sequence = s.sequence
		}
	}
	hypothesis := s.syntax.value.FieldHypothesis
	if mode&httpNeedsTeacher != 0 {
		in.measure(s, teacher)
		in.flags[8] = hypothesis
	}
	if mode&httpNeedsContext != 0 {
		a := &w.views.fields[v.Index]
		in.location = v.Location
		in.container = traceContainer(v.Location, modelFraming(a.container))
		in.role = w.positionRole(v.Location, a)
		if a.container == httpEmbeddedParts && v.Location == LocBody && a.component == httpValueOnly && !a.identifier {
			switch a.partShape {
			case modelPartName:
				in.role = "filename"
			case modelPartContent:
				in.role = "file_content"
			}
		}
		in.flags = [9]bool{a.unstable, a.residual, a.invalidEscapes != 0, a.fastScalar, a.identifier, a.formPlus, a.modelFilename(), a.component != httpValueOnly, hypothesis}
	}
}

func (in *semanticMeasurements) project(x *HTTPSemanticVector, field *HTTPParamVector, global *HTTPGlobalVector, mode httpSemanticProjection) {
	copy(x[:88], field[:88])
	copy(x[88:104], in.sequence[:])
	if mode&httpNeedsTeacher != 0 {
		in.contrasts(x[161:191])
	}
	if mode&httpNeedsContext == 0 {
		return
	}
	copy(x[104:136], field[88:120])
	clear(x[136:161])
	x[136+locationIndex(in.location)] = 1
	kind := in.container
	for k, label := range [...]string{"form", "json", "multipart", "rpc", "opaque"} {
		x[141+k] = httpBit(kind == label)
	}
	x[146] = 1 // Only separate values qualify.
	role := in.role
	for k, label := range [...]string{"filename", "file_content", "rpc_field"} {
		x[149+k] = httpBit(role == label)
	}
	for k, b := range in.flags {
		x[152+k] = httpBit(b)
	}
	copy(x[191:319], global[:])
	for i := 0; i < 39; i++ {
		j := i + 24
		if i >= 32 {
			j = i - 32 + 81
		} else if i >= 16 {
			j = i - 16 + 60
		}
		x[319+i] = global[j] - x[j]
	}
}

func (in *semanticMeasurements) measure(s *httpSemanticSlot, m *PayloadSemanticRankModel) {
	score := &in.score
	var input semanticInput
	raw, declared := s.parts[0], s.part(s.declared)
	mask := s.mask()

	for j, p := range s.parts {
		if mask&(1<<j) == 0 {
			continue
		}
		if s.shared&(1<<j) != 0 {
			score[j] = score[0]
			continue
		}
		if p.changes != 0 {
			in.changed++
		}
		if j != 0 && p.x == raw.x && p.grams == raw.grams {
			score[j] = score[0]
			continue
		}
		copy(input.values[:semanticWidth], p.x[:])
		structure, first := m.semantics(&input)
		joint := m.support(&input, &p.grams, first)
		score[j] = [2]float32{float32(structure), float32(joint)}
	}
	in.modes, in.terminal, in.declared = mask, s.terminal, s.declared
	in.rawLanguage, in.declaredLanguage = raw.language, declared.language
	in.rawBytes, in.declaredBytes, in.edits = raw.bytes, declared.bytes, declared.changes
}
func (in *semanticMeasurements) contrasts(dst []float32) {
	score, mask := &in.score, in.modes
	// Score families stay separate. Maxima are coordinate-wise context,
	// never attributed as an individual reading or a concrete witness.
	for k := 0; k < 2; k++ {
		wire, primary := score[0][k], score[in.declared][k]
		lo, hi, last := float32(40), float32(-40), float32(-40)
		for i, p := range score {
			if mask&(1<<i) == 0 {
				continue
			}
			lo, hi = min(lo, p[k]), max(hi, p[k])
			if in.terminal&(1<<i) != 0 {
				last = max(last, p[k])
			}
		}
		if in.terminal == 0 {
			last = primary
		}
		dst[k], dst[2+k], dst[4+k], dst[6+k], dst[8+k] = wire, primary, last, hi, lo
		dst[10+k], dst[12+k], dst[14+k] = primary-wire, hi-lo, last-primary
	}
	dst[16], dst[17] = dst[0]-dst[1], dst[2]-dst[3]
	dst[18], dst[19], dst[20] = httpBit(in.declaredLanguage != 0), httpBit(in.rawLanguage != 0), httpBit(in.declaredLanguage != in.rawLanguage)
	n := float32(max(1, in.rawBytes))
	dst[21], dst[22] = float32(in.declaredBytes)/n, float32(in.edits)/n
	dst[23], dst[24], dst[25] = float32(in.changed), float32(bits.OnesCount8(uint8(in.terminal))), 1
	dst[26], dst[27], dst[28], dst[29] = httpBit(in.declared == ragel.FieldIdentity), httpBit(in.declared == ragel.FieldPercent), httpBit(in.declared == ragel.FieldJSONString), httpBit(in.flags[8])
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
