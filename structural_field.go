package secvec

import (
	"math"
	"strings"

	"github.com/yaklang/minirehs/ragel"
)

// FieldVector projects morphology, byte transitions, a signed gram
// sketch and grammar from the same declared interpretation. No evidence
// from the inferred normalization or winning track is mixed in. The
// declared field encoding can itself include Base64.
// Inspect Observed, Complete and HasSequence before using the coordinates.
// All coordinates are in [0,1] except the two signed blocks at 24..43.
type FieldVector [96]float32

const FieldVectorVersion = "secvec.field.v1"

// Observed also distinguishes a measured empty field from an absent view.
func (v *FieldVector) Observed() bool { return v != nil && v[44] != 0 }

// Complete reports decoder and grammar coverage. A complete measurement
// need not be syntactically valid. Consult the parent projection for
// mapping limits, then check enclosing request and field coverage too.
func (v *FieldVector) Complete() bool { return v.Observed() && v[45] != 0 && v[46] != 0 }

// HasSequence reports availability of the optional 32 transition features.
func (v *FieldVector) HasSequence() bool { return v.Observed() && v[47] != 0 }

// FieldFeatureNames returns the detached schema in projection order.
func FieldFeatureNames() (names [len(FieldVector{})]string) {
	copy(names[:], []string{
		"length_log", "byte_entropy", "distinct", "symbol_richness",
		"letter", "digit", "blank", "control", "non_ascii", "symbol",
		"quote", "bracket", "slash", "backslash", "percent", "plus",
		"case_flip", "repeat", "class_switch", "valid_utf8",
		"natural_text", "byte_token_gap", "byte_role_gap", "peak_frequency",
		"transition_0", "transition_1", "transition_2", "transition_3",
		"transition_4", "transition_5", "transition_6", "transition_7",
		"sketch_0", "sketch_1", "sketch_2", "sketch_3", "sketch_4", "sketch_5",
		"sketch_6", "sketch_7", "sketch_8", "sketch_9", "sketch_10", "sketch_11",
		"observed", "bytes_complete", "grammar_covered", "has_sequence",
	})
	seq := SequenceFeatureNames()
	for i, n := range seq[:32] {
		names[48+i] = "sequence_" + strings.TrimPrefix(n, "raw_")
	}
	copy(names[80:], []string{
		"sql", "html", "javascript", "css", "xml", "json",
		"complete", "partial", "ambiguous", "error", "limited", "coverage",
		"depth", "nodes", "parents", "role_changes",
	})
	return
}

func (v *FieldVector) project(sc *ragel.Scratch, p *ragel.FieldProfile, raw *ragel.SyntaxSummary, field *ragel.FieldSyntax) {
	t, q := raw, sc.TrackSequence(ragel.TrackRaw)
	if field != nil {
		t, q = field.Summary, sc.FieldSequence()
	}
	v.projectProfile(p, t, q)
}

func grammarCovered(p *ragel.FieldProfile, t *ragel.SyntaxSummary) bool {
	return !t.Status.Incomplete() && uint64(t.Processed) == t.Bytes && t.Bytes == uint64(p.Bytes)
}

func (v *FieldVector) projectProfile(p *ragel.FieldProfile, t *ragel.SyntaxSummary, q *ragel.SyntaxSequence) {
	if t == nil {
		return
	}
	v[44], v[45] = 1, contentBit(p.Complete)
	v[46] = contentBit(grammarCovered(p, t))
	if q != nil {
		v[47] = 1
		sequenceBlock(v[48:80], t, q)
	}
	grammarPrefix(v[80:], t)
	v[19] = contentBit(p.ValidUTF8)
	if p.Bytes == 0 {
		return
	}
	n := int(p.Bytes)
	var letters, digits, blanks, controls, high, symbols, distinct, unique, vowels, peak int
	var classes [6]int
	for i, c := range p.Frequency {
		if c == 0 {
			continue
		}
		b := byte(i)
		count := int(c)
		classes[syntaxRole(b)] += count
		peak = max(peak, count)
		distinct++
		switch {
		case (b|32)-'a' < 26:
			letters += count
			switch b | 32 {
			case 'a', 'e', 'i', 'o', 'u':
				vowels += count
			}
		case b >= '0' && b <= '9':
			digits += count
		case b == ' ' || b == '\t' || b == '\n' || b == '\r':
			blanks += count
		case b < 32 || b == 127:
			controls += count
		case b >= 128:
			high += count
		default:
			symbols += count
			unique++
		}
	}
	v[0] = clamp01(math.Log1p(float64(n)) / math.Log1p(4096))
	v[1] = clamp01(p.Entropy() / 8)
	v[2] = structureRatio(float32(distinct), float32(n))
	v[3] = structureRatio(float32(unique), float32(min(n, 20)))
	for j, c := range [...]int{letters, digits, blanks, controls, high, symbols, classes[synQuote], classes[synBracket], int(p.Frequency['/']), int(p.Frequency['\\']), int(p.Frequency['%']), int(p.Frequency['+'])} {
		v[4+j] = structureRatio(float32(c), float32(n))
	}
	var trans [36]int
	switches := 0
	for a, row := range p.Transitions {
		for b, count := range row {
			trans[a*6+b] = int(count)
			if a != b {
				switches += int(count)
			}
		}
	}
	v[16] = structureRatio(float32(p.CaseFlips), float32(p.AdjacentLetters))
	v[17] = structureRatio(float32(p.Repeats), float32(n-1))
	v[18] = structureRatio(float32(switches), float32(n-1))
	v[20] = computeNaturalTextLike(n, p.ValidUTF8, high, letters, vowels, blanks, symbols)
	if q != nil && v.Complete() {
		if t.Tokens != 0 {
			v[21] = float32(math.Abs(float64(v[1]) - float64(v[64])))
		}
		if t.Events != 0 {
			v[22] = float32(math.Abs(float64(v[1]) - float64(v[68])))
		}
	}
	v[23] = structureRatio(float32(peak), float32(n))
	if n > 1 {
		projectSyntaxSpectrum(&trans, n-1, nil, v[24:32])
	}
	copy(v[32:44], p.Sketch[:])
}
