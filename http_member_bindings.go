package secvec

import "github.com/yaklang/secvec/morpheme"

// A single JSON document may contain objects with identical keys in
// different scopes. A sibling must have the same opening coordinate
// and the same exact decoded name. Neither role hashes nor projections
// of wide characters are suitable for binding.
type jsonMemberBindings struct {
	table            morpheme.MemberTable
	name             []byte
	escaped, decoded bool
	replacement      int // one-based field ordinal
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
	if len(name) == 0 || s.replacement != 0 || len(value) == 0 || g.bad {
		return
	}
	kind := morpheme.AtomInteger
	if quoted {
		if g.keyEscape || g.quotedRecord {
			return
		}
		kind = morpheme.AtomStringLiteralCandidate
	} else if value[0] == 't' || value[0] == 'f' {
		kind = morpheme.AtomKeywordCandidate
	} else if g.realNumber || value[0] == 'n' {
		return
	} else if string(value) == "-0" {
		value = value[1:]
	}
	if rel, decoded := s.table.Bind(scope, name, kind, value, s.escaped); rel == morpheme.ValRelNotEqual {
		s.replacement = slot + 1
		s.decoded = decoded
	}
}
