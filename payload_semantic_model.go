package secvec

import (
	"encoding/binary"
	"errors"
	"math"
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
)

const (
	semanticWidth    = len(InterpretationVector{})
	semanticBits     = 64 * len(ragel.FieldGrams{})
	semanticSelect   = 192
	semanticReplicas = 3
)

// PayloadSemanticRankModel combines view-specific structure, expressions
// and lexical sketches. It is immutable after decoding and is never loaded
// by default. The fixed layout uses secvec.interpretation.v1 and
// ragel.field-grams.v1. The original payload classifier stays independent.
type PayloadSemanticRankModel struct {
	rawSupport, rawConfirmation   float64
	viewSupport, viewConfirmation float64
	expression                    float64
	affine                        [semanticReplicas + 2][2]float64
	structure, rules              [semanticReplicas]*httpForest
	columns                       [semanticSelect]uint16
	joint                         *httpForest
	bias                          float64
	weights                       [semanticBits]float64
}

// DecodePayloadSemanticRankModel checks the SVSEMR01 envelope and each
// nested forest before use. Load only from a trusted training pipeline.
// Checksums protect against accidental corruption, not substitution.
func DecodePayloadSemanticRankModel(data []byte) (*PayloadSemanticRankModel, error) {
	b, n := rankHeader(data, "SVSEMR01")
	invalid := errors.New("secvec: invalid payload semantic rank model")
	if n != semanticReplicas || ragel.FieldGramsVersion != "ragel.field-grams.v1" || InterpretationVersion != "secvec.interpretation.v1" {
		return nil, invalid
	}
	read := func(xs ...*float64) bool {
		if len(b) < 8*len(xs) {
			return false
		}
		for _, x := range xs {
			*x = math.Float64frombits(binary.LittleEndian.Uint64(b))
			if !(math.Abs(*x) <= 1e6) {
				return false
			}
			b = b[8:]
		}
		return true
	}
	m := new(PayloadSemanticRankModel)
	if !read(&m.rawSupport, &m.rawConfirmation, &m.viewSupport, &m.viewConfirmation, &m.expression) ||
		m.rawSupport >= m.rawConfirmation || m.viewConfirmation > m.rawConfirmation {
		return nil, invalid
	}
	for i := range m.affine {
		if !read(&m.affine[i][0], &m.affine[i][1]) || m.affine[i][0] <= 0 {
			return nil, invalid
		}
	}
	for i := range m.structure {
		m.structure[i] = b.next("SVSEST01", semanticWidth)
		if m.structure[i] == nil {
			return nil, invalid
		}
	}
	for i := range m.rules {
		m.rules[i] = b.next("SVSEXP01", semanticWidth)
		if m.rules[i] == nil {
			return nil, invalid
		}
	}
	if len(b) < 2*len(m.columns) {
		return nil, invalid
	}
	for i := range m.columns {
		k := binary.LittleEndian.Uint16(b)
		if int(k) >= semanticBits || i != 0 && k <= m.columns[i-1] {
			return nil, invalid
		}
		m.columns[i] = k
		b = b[2:]
	}
	m.joint = b.next("SVSEMIX1", semanticWidth+semanticSelect)
	if m.joint == nil || !read(&m.bias) || len(b) != 8*len(m.weights) {
		return nil, invalid
	}
	for i := range m.weights {
		if !read(&m.weights[i]) {
			return nil, invalid
		}
	}
	return m, nil
}

func (m *PayloadSemanticRankModel) standardize(j int, value float64) float64 {
	a := m.affine[j]
	return min(18, max(-18, value*a[0]+a[1]))
}

// Fit and inference both use binary presence, not the number of matches.
// Only nonzero coordinates contribute to the normalized projection.
func (m *PayloadSemanticRankModel) lexical(g *ragel.FieldGrams) float64 {
	var sum float64
	count := 0
	for j, word := range g {
		count += bits.OnesCount64(word)
		for ; word != 0; word &= word - 1 {
			sum += m.weights[j*64+bits.TrailingZeros64(word)]
		}
	}
	if count == 0 {
		return m.bias
	}
	return m.bias + 5*sum/math.Sqrt(float64(count))
}

func (m *PayloadSemanticRankModel) semantics(x *InterpretationVector) (mean, first float64) {
	for i, f := range m.structure {
		s := m.standardize(i, f.margin(x[:]))
		if i == 0 {
			first = s
		}
		mean += s
	}
	return mean / semanticReplicas, first
}

func (m *PayloadSemanticRankModel) support(x *InterpretationVector, g *ragel.FieldGrams, first float64) float64 {
	var mixed [semanticWidth + semanticSelect]float32
	copy(mixed[:], x[:])
	for j, bit := range m.columns {
		mixed[semanticWidth+j] = float32(g[bit>>6] >> (bit & 63) & 1)
	}
	tree := m.standardize(semanticReplicas, m.joint.margin(mixed[:]))
	linear := m.standardize(semanticReplicas+1, m.lexical(g))
	return (tree + first + linear) / 3
}

func (m *PayloadSemanticRankModel) expressionMargin(x *InterpretationVector) float64 {
	var sum float64
	for _, f := range m.rules {
		sum += f.margin(x[:])
	}
	return sum/semanticReplicas - m.expression
}
