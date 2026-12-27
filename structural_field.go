package secvec

import (
	"math"
	"strings"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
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

func (v *FieldVector) project(facts *ragel.SyntaxFacts, p *ragel.FieldProfile, raw *ragel.SyntaxSummary, field *ragel.FieldSyntax) {
	t, q := raw, facts.Raw.Sequence.Copy()
	if field != nil {
		t, q = field.Summary, facts.Field.Sequence.Copy()
	}
	v.projectProfile(p, t, q)
}

func grammarCovered(p *ragel.FieldProfile, t *ragel.SyntaxSummary) bool {
	return !t.Status.Incomplete() && uint64(t.Processed) == t.Bytes && t.Bytes == uint64(p.Bytes)
}

// Density features have different classes than the transition spectrum.
// For example, '_' contributes to symbol density and transitions as a letter.
type fieldByteRole struct{ class, vowel, symbol uint8 }

var fieldByteRoles = func() (a [256]fieldByteRole) {
	const (
		letter = iota
		digit
		space
		control
		high
		symbol
	)
	for i := range a {
		b := byte(i)
		switch {
		case (b|32)-'a' < 26:
			a[i].class = letter
			switch b | 32 {
			case 'a', 'e', 'i', 'o', 'u':
				a[i].vowel = 1
			}
		case b >= '0' && b <= '9':
			a[i].class = digit
		case b == ' ' || b == '\t' || b == '\n' || b == '\r':
			a[i].class = space
		case b < 32 || b == 127:
			a[i].class = control
		case b >= 128:
			a[i].class = high
		default:
			a[i].class = symbol
			a[i].symbol = 1
		}
	}
	return
}()

func fieldLog(n uint32) float64 {
	if n < uint32(len(entropyLog2LUT)) {
		return entropyLog2LUT[n]
	}
	return math.Log2(float64(n))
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
	var distinct, unique, vowels, peak int
	var freq, classes [6]int
	var sum float64
	// Short fields leave most bins empty. Skip zero blocks without
	// changing the summation order used by FieldProfile.Entropy.
	for k := 0; k < len(p.Frequency); k += 8 {
		block := (*[8]uint32)(p.Frequency[k : k+8])
		if block[0]|block[1]|block[2]|block[3]|block[4]|block[5]|block[6]|block[7] == 0 {
			continue
		}
		for m, c := range block {
			if c == 0 {
				continue
			}
			b := byte(k + m)
			count := int(c)
			if c > 1 {
				// Cache only the log. Precomputing the product would
				// change rounding on architectures with fused multiply-add.
				sum += float64(c) * fieldLog(c)
			}
			classes[syntaxRole(b)] += count
			peak = max(peak, count)
			distinct++
			role := fieldByteRoles[b]
			freq[role.class] += count
			unique += int(role.symbol)
			vowels += int(role.vowel) * count
		}
	}
	letters, digits, blanks, controls, high, symbols := freq[0], freq[1], freq[2], freq[3], freq[4], freq[5]
	v[0] = clamp01(math.Log1p(float64(n)) / math.Log1p(4096))
	v[1] = clamp01((fieldLog(p.Bytes) - sum/float64(n)) / 8)
	v[2] = structureRatio(float32(distinct), float32(n))
	v[3] = structureRatio(float32(unique), float32(min(n, 20)))
	for j, c := range [...]int{letters, digits, blanks, controls, high, symbols, classes[fieldplan.SyntaxQuote], classes[fieldplan.SyntaxBracket], int(p.Frequency['/']), int(p.Frequency['\\']), int(p.Frequency['%']), int(p.Frequency['+'])} {
		v[4+j] = structureRatio(float32(c), float32(n))
	}
	var trans [36]int
	switches := 0
	for a, row := range &p.Transitions {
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
