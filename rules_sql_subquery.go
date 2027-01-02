package secvec

import "github.com/yaklang/minirehs/ragel"

// A scalar subquery is not a literal pair. Look for a parenthesized
// projection first, then verify its use in this field at EOF. Do not
// enable a second stream scan or a general SQL parser on ordinary text.
func (m *docContextModule) scalarSubqueries(b *ragel.Builder) {
	m.spec.flags.scalarSubquery = b.Flag("scalar_subquery")
	lead := b.GuardPrevTrimInSet(ragel.BuildByteSetMask("("), false, 0, b.LitI("select"))
	b.OnMatch(b.GuardOffsetBelow(maxNumericView, lead), func(c *ragel.ActionCtx) {
		if !c.InCodeFence() && c.Track() != ragel.TrackBase64 {
			c.TrackState(m.spec.subs.docCtx).(*docContextTrackState).hasSelectGroup = true
		}
	})
}

func scalarSubquery(p []byte) bool {
	return secVecSQLExprPlan.EvalNestedSelectBytes(p)
}

// sqlScalarReader is the minimal bounded cursor retained for rules_sql_document.go,
// rules_launch_embedded.go, and payload_interruption.go.
type sqlScalarReader struct {
	p []byte
}

func (s *sqlScalarReader) skip() {
	for len(s.p) != 0 {
		switch s.p[0] {
		case ' ', '\t', '\v', '\f':
			s.p = s.p[1:]
		default:
			return
		}
	}
}

func (s *sqlScalarReader) take(t string) bool {
	s.skip()
	n := len(t)
	if len(s.p) < n || !eqFoldASCII(s.p[:n], t) {
		return false
	}
	if isASCIIAlphaByte(t[n-1]) && len(s.p) > n && sqlNameByte(s.p[n]) {
		return false
	}
	s.p = s.p[n:]
	return true
}

func sqlNameByte(c byte) bool { return isASCIIAlphaByte(c) || jsonDigit(c) || c == '_' }

func (s *sqlScalarReader) name() bool {
	s.skip()
	if len(s.p) == 0 || !(isASCIIAlphaByte(s.p[0]) || s.p[0] == '_') {
		return false
	}
	for len(s.p) > 0 && sqlNameByte(s.p[0]) {
		s.p = s.p[1:]
	}
	return true
}

func (s *sqlScalarReader) digits() bool {
	s.skip()
	i := 0
	for i < len(s.p) && jsonDigit(s.p[i]) {
		i++
	}
	s.p = s.p[i:]
	return i != 0
}

func (s *sqlScalarReader) ordinal() bool {
	s.skip()
	n := len(s.p)
	return s.digits() && n-len(s.p) <= 20 && (len(s.p) == 0 || !sqlNameByte(s.p[0]))
}

func (s *sqlScalarReader) qualifiedName(requireDot bool) bool {
	if !s.name() {
		return false
	}
	n := 1
	for s.take(".") {
		if n == 4 || !s.name() {
			return false
		}
		n++
	}
	return !requireDot || n > 1
}

func (s *sqlScalarReader) comparison() bool {
	return s.take("<>") || s.take("!=") || s.take("<=") || s.take(">=") || s.take("=") || s.take(">") || s.take("<")
}

func (s *sqlScalarReader) literal() ([]byte, bool) {
	if !s.take("'") {
		return nil, false
	}
	b := s.p
	for i := 0; i < len(b); i++ {
		switch {
		case b[i] < ' ':
			return nil, false
		case b[i] == '\'':
			if i > 0 && b[i-1] == '\\' {
				return nil, false
			}
			if i+1 < len(b) && b[i+1] == '\'' {
				i++
				continue
			}
			s.p = s.p[i+1:]
			return b[:i], true
		}
	}
	return nil, false
}

func (s *sqlScalarReader) stringArgument() bool {
	b, ok := s.literal()
	return ok && len(b) > 0
}
