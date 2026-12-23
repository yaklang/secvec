package secvec

import (
	"unicode/utf8"

	"github.com/yaklang/secvec/morpheme"
)

// A single JSON document may contain objects with identical keys in
// different scopes. A sibling must have the same opening coordinate
// and the same exact decoded name. Neither role hashes nor projections
// of wide characters are suitable for binding.
type jsonMemberBindings struct {
	table                    morpheme.MemberTable
	name                     []byte
	escaped, decoded, visual bool
	spelling                 morpheme.ShortSpelling
	replacement              int // one-based field ordinal
}

func (s *jsonMemberBindings) decodeName(raw []byte, pb *httpParamBatch) ([]byte, bool) {
	s.spelling = morpheme.ShortSpelling{}
	return decodeEscapedSlice(raw, pb, 256, &s.spelling)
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

// Only a scalar with an actual admitted field may own the explanation.
// Integral spellings are canonical after validation except for -0.
// Other numeric spellings and unresolved string escapes are unknown.
func (s *jsonMemberBindings) scalar(scope int, g *jsonGrammar, value []byte, quoted bool, slot int) {
	name := s.name
	s.name = nil
	if len(name) == 0 || s.replacement != 0 && !s.visual || len(value) == 0 || g.bad {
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
	} else if g.realNumber || value[0] == 'n' {
		return
	} else if string(value) == "-0" {
		value = value[1:]
	}
	var mixed []byte
	if s.escaped {
		mixed = s.spelling.Mixed()
	}
	r := s.table.Compare(scope, name, mixed, kind, value, s.escaped || quoted && g.keyEscape)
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

func (v *escapedMemberValue) literal(run []byte) {
	if v.n < 0 || len(run) > len(v.data)-v.n {
		v.n = -1
		return
	}
	v.n += copy(v.data[v.n:], run)
}

func (v *escapedMemberValue) unit(r rune) {
	n := utf8.RuneLen(r)
	if v.n < 0 || n < 1 || n > len(v.data)-v.n {
		v.n = -1
		return
	}
	v.n += utf8.EncodeRune(v.data[v.n:], r)
}
