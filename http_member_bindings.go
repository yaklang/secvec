package secvec

import (
	"math"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
)

// A single JSON document may contain objects with identical keys in
// different scopes. A sibling must have the same opening coordinate
// and the same exact decoded name. Neither role hashes nor projections
// of wide characters are suitable for binding.
type jsonMemberBindings struct {
	table                    morpheme.MemberTable
	name                     []byte
	escaped, decoded, visual bool
	mixed                    [morpheme.MaxVerifySpanBytes]byte
	mixedLen                 int
	replacement              int // one-based field ordinal
}

func (s *jsonMemberBindings) decodeName(raw []byte, pb *httpParamBatch) ([]byte, bool) {
	var spelling morpheme.ShortSpelling
	name, meta := decodeEscapedSlice(raw, pb, 256, &spelling)
	s.mixedLen = copy(s.mixed[:], spelling.Mixed())
	return name, meta
}

func (s *jsonMemberBindings) projectedKey(q *jsonKeyProjection) {
	s.mixedLen = 0
	f := q.facts
	if f.Simple || f.RawNonASCII || f.Surrogate || q.spelling.Tags != byte(morpheme.SpellingLatin|morpheme.SpellingOther) {
		return
	}
	if b := q.spelling.Bytes(); len(b) <= len(s.mixed) {
		s.mixedLen = copy(s.mixed[:], b)
	}
}

func (s *jsonMemberBindings) key(raw, unescaped []byte, g *jsonGrammar) {
	s.escaped = g.keyEscape
	s.name = raw
	if s.escaped {
		// The existing decoder has a 256 byte output cap. A key outside
		// this bound, or a surrogate substitution, cannot supply identity.
		if len(raw) > 6*morpheme.MaxVerifySpanBytes || g.keySurrogate {
			s.name = nil
			return
		}
		s.name = unescaped
	}
}

func (g *jsonGrammar) descriptorNumber(first byte) descriptorValue {
	if !jsonDigit(first) && first != '-' || g.realNumber || g.decimal.Status&ragel.Overflow != 0 || g.decimal.Coefficient > math.MaxInt64 {
		return descriptorValue{}
	}
	n := int64(g.decimal.Coefficient)
	if g.decimal.Negative {
		n = -n
	}
	return descriptorValue{integer: true, n: n}
}

// Only a scalar with an actual admitted field may own the explanation.
// Integral spellings are canonical after validation except for -0.
func (s *jsonMemberBindings) scalar(scope int, g *jsonGrammar, value []byte, quoted bool, slot int) {
	name := s.name
	s.name = nil
	if len(name) == 0 || s.replacement != 0 && !s.visual || !quoted && len(value) == 0 || g.bad {
		return
	}
	kind := morpheme.AtomInteger
	if quoted {
		if g.quotedRecord {
			return
		}
		if g.keyEscape {
			if g.escapedScalar.n <= 0 || g.keySurrogate {
				return
			}
			value = g.escapedScalar.data[:g.escapedScalar.n]
		}
		kind = morpheme.AtomStringLiteralCandidate
	} else if value[0] == 't' || value[0] == 'f' {
		kind = morpheme.AtomKeywordCandidate
	} else if value[0] == 'n' {
		return
	} else if g.realNumber {
		if g.decimal.Status&ragel.Overflow != 0 {
			return
		}
		key, n := morpheme.DecimalIdentity(g.decimal.Coefficient, g.decimal.Power, g.decimal.Negative)
		value = key[:n]
	} else if string(value) == "-0" {
		value = value[1:]
	}
	var mixed []byte
	if s.escaped {
		if s.mixedLen > 0 {
			mixed = s.mixed[:s.mixedLen]
		}
	}
	var r morpheme.MemberComparison
	decoded := s.escaped || quoted && g.keyEscape
	if quoted && len(value) == 0 {
		r = s.table.CompareType(scope, name, kind, decoded)
	} else {
		r = s.table.Compare(scope, name, mixed, kind, value, decoded)
	}
	if r.Relation == morpheme.ValRelNotEqual || r.VisualConflict && s.replacement == 0 {
		s.replacement = slot + 1
		s.decoded, s.visual = r.Decoded, r.VisualConflict
	}
}

// escapedMemberValue collects only complete, bounded scalars from the
// JSON tokenizer. The tokenizer passes through literal runs unchanged
// and supplies each Unicode unit once. A skipped prefix, surrogate,
// other escape or overflow cannot establish a competing value.
type escapedMemberValue struct {
	data [morpheme.MaxVerifySpanBytes]byte
	n    int
}
