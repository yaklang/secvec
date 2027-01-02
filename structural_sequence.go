package secvec

import (
	"math"
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
)

// SequenceVector adds three independent 32-coordinate blocks. The first
// describes the raw observation, the second the primary grammar view,
// and the third compares raw with the field and normalized observations.
// A primary prefix can be incomplete. Availability and processing limits
// are separate from a model verdict. All coordinates lie in [0,1].
type SequenceVector [96]float32

const SequenceVersion = "secvec.sequence.v1"

// SequenceFeatureNames returns a detached schema in projection order.
func SequenceFeatureNames() (names [96]string) {
	block := [32]string{
		"name", "number", "quote", "bracket", "separator", "operator", "break", "other_token",
		"atom", "value", "role_operator", "keyword", "expression", "group", "recovery", "other_role",
		"token_entropy", "token_joint", "token_conditional", "token_prediction",
		"role_entropy", "role_joint", "role_conditional", "role_prediction",
		"role_continuity", "depth_change", "parent", "operand_link",
		"gap_zero", "gap_short", "gap_long", "gap_sd",
	}
	for i, n := range block {
		names[i] = "raw_" + n
		names[i+32] = "primary_" + n
	}
	for i, n := range [...]string{"tokens_tv", "roles_tv", "token_pairs_tv", "role_pairs_tv", "role_gain", "role_loss", "operand_gain", "operand_loss"} {
		names[64+i] = "field_" + n
		names[72+i] = "normalized_" + n
	}
	copy(names[80:], []string{
		"byte_entropy", "byte_entropy_measured", "byte_token_gap", "byte_role_gap",
		"primary_sql_events", "primary_html_events", "primary_javascript_events", "primary_css_events",
		"primary_xml_events", "primary_json_events", "primary_promql_events", "primary_competition",
		"raw_observed", "field_changed", "normalized_observed", "base64_primary",
	})
	return
}

// TransitionDistance reports the total variation of the single and
// adjacent-pair distributions in two observed transition summaries.
// Each argument represents an independently completed stream.
func TransitionDistance(x, y ragel.SyntaxTransitions) (single, pairs float32) {
	return sequenceTV(&x, &y)
}

// Transition counts are normalized within each stream. Use a point mass
// for the absence of observations, so empty vs empty is zero and empty
// vs nonempty is one. Do not turn a missing track into an empty stream.
func sequenceTV(x, y *ragel.SyntaxTransitions) (float32, float32) {
	var a, b, c, d uint32
	for i, n := range x.Counts {
		a += n
		b += y.Counts[i]
		for j, m := range x.Pairs[i] {
			c += m
			d += y.Pairs[i][j]
		}
	}
	var marginal, joint float64
	if a == 0 || b == 0 {
		if a != b {
			marginal = 2
		}
	} else {
		for i, n := range x.Counts {
			marginal += math.Abs(float64(n)/float64(a) - float64(y.Counts[i])/float64(b))
		}
	}
	if c == 0 || d == 0 {
		if c != d {
			joint = 2
		}
	} else {
		for i, row := range x.Pairs {
			for j, n := range row {
				joint += math.Abs(float64(n)/float64(c) - float64(y.Pairs[i][j])/float64(d))
			}
		}
	}
	return float32(marginal * .5), float32(joint * .5)
}

func sequenceChanges(v []float32, raw, other *ragel.SyntaxSequence) {
	v[0], v[2] = sequenceTV(&raw.Tokens, &other.Tokens)
	v[1], v[3] = sequenceTV(&raw.Roles, &other.Roles)
	var x, y uint32
	for i, n := range raw.Roles.Counts {
		x += n
		y += other.Roles.Counts[i]
	}
	if x < y {
		v[4] = structureCount(y - x)
	} else {
		v[5] = structureCount(x - y)
	}
	if raw.OperandLinks < other.OperandLinks {
		v[6] = structureCount(other.OperandLinks - raw.OperandLinks)
	} else {
		v[7] = structureCount(raw.OperandLinks - other.OperandLinks)
	}
}

func sequenceBlock(v []float32, t *ragel.SyntaxSummary, q *ragel.SyntaxSequence) {
	for i, n := range q.Tokens.Counts {
		v[i] = structureRatio(float32(n), float32(t.Tokens))
		v[8+i] = structureRatio(float32(q.Roles.Counts[i]), float32(t.Events))
	}
	lex, syntax := q.Tokens.Complexity(), q.Roles.Complexity()
	// Eight classes have at most three bits per symbol.
	v[16], v[17], v[18], v[19] = float32(lex.Entropy/3), float32(lex.Bigram/6), float32(lex.Conditional/3), float32(lex.Prediction)
	v[20], v[21], v[22], v[23] = float32(syntax.Entropy/3), float32(syntax.Bigram/6), float32(syntax.Conditional/3), float32(syntax.Prediction)
	n := float32(syntax.Pairs)
	v[24] = structureRatio(n, float32(t.Events))
	v[25] = structureRatio(float32(q.DepthChanges), n)
	v[26] = structureRatio(float32(q.Parents), n)
	v[27] = structureRatio(float32(q.OperandLinks), float32(q.Roles.Counts[ragel.RoleOperatorClass]))
	g := q.Gaps
	count := float64(g[0] + g[1] + g[2] + g[3] + g[4])
	v[28] = structureRatio(float32(g[0]), n)
	v[29] = structureRatio(float32(g[1]+g[2]), n)
	v[30] = structureRatio(float32(g[3]+g[4]), n)
	if count > 1 {
		mean := float64(q.GapBytes) / count
		variance := max(0, float64(q.GapSquares)/count-mean*mean)
		v[31] = structureRatio(float32(math.Sqrt(variance)), float32(t.Processed))
	}
}

func (p *StructureProjection) projectSequence(facts *ragel.SyntaxFacts, tracks *[structureTracks]*ragel.SyntaxSummary, raw *ragel.SyntaxSequence) {
	v := &p.Sequence
	sequenceBlock(v[:32], tracks[StructureRaw], raw)
	field, norm := facts.Field.Sequence.Copy(), facts.Decoded.Sequence.Copy()
	primary := raw
	switch p.Primary {
	case StructureField:
		primary = field
	case StructureNormalized:
		primary = norm
	case StructureBase64:
		primary = facts.Base64.Sequence.Copy()
	}
	if primary == raw {
		copy(v[32:64], v[:32])
	} else if primary != nil {
		sequenceBlock(v[32:64], tracks[p.Primary], primary)
	}
	if field != nil && p.FieldView() == StructureField {
		sequenceChanges(v[64:72], raw, field)
		v[93] = 1
	}
	if norm != nil {
		sequenceChanges(v[72:80], raw, norm)
		v[94] = 1
	}
	// Freq is a saturating uint16 histogram. Restrict the contrast
	// to a complete raw lane with exact counts for this field.
	var freq [256]uint16
	var mask [4]uint64
	if n := facts.Histogram(&freq, &mask); n > 0 && n <= math.MaxUint16 && uint64(n) == tracks[StructureRaw].Bytes && uint32(n) == tracks[StructureRaw].Processed {
		var seen int
		for w, m := range mask {
			for ; m != 0; m &= m - 1 {
				seen += int(freq[w*64+bits.TrailingZeros64(m)])
			}
		}
		if seen == n {
			h := shannonEntropyMasked(&freq, &mask, n) / 8
			v[80], v[81] = float32(h), 1
			if tracks[StructureRaw].Tokens > 0 {
				v[82] = float32(math.Abs(h - float64(v[16])))
			}
			if tracks[StructureRaw].Events > 0 {
				v[83] = float32(math.Abs(h - float64(v[20])))
			}
		}
	}
	if primary != nil {
		t := tracks[p.Primary]
		for i, n := range primary.ByLanguage {
			v[84+i] = structureRatio(float32(n), float32(t.Events))
		}
		v[91] = structureRatio(float32(bits.OnesCount8(uint8(t.Alternatives))), float32(bits.OnesCount8(uint8(t.Languages|t.Alternatives))))
	}
	v[92] = 1
	if p.Primary == StructureBase64 {
		v[95] = 1
	}
}
