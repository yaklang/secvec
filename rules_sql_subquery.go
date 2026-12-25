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

// The recognizer consumes a single complete expression. Grouping is
// bounded and every successful branch consumes input. A parenthesized
// constant projection alone is common in prose and is insufficient.
type sqlScalarReader struct {
	p           []byte
	queries     int
	bound       bool
	allowColumn bool
}

func scalarSubquery(p []byte) bool {
	if len(p) < 10 || len(p) > maxNumericView {
		return false
	}
	s := sqlScalarReader{p: p}
	// A quoted string can itself contain a query example. Accept a
	// quote boundary only if both concatenations enclose a complete,
	// parenthesized projection and end at the matching quote.
	if t := s; t.quotedProjection() {
		return true
	}
	s.bound = s.take("or") || s.take("and") || s.take("xor")
	if !s.expression(0) || s.queries == 0 || !s.bound {
		return false
	}
	// A terminal comment must follow a complete expression. Never join
	// a truncated operand with material beyond a line boundary.
	if s.take("--") || s.take("#") {
		s.take("-")
	} else if s.take("/*") {
		s.take("*/")
	}
	s.skip()
	return len(s.p) == 0
}

func (s *sqlScalarReader) quotedProjection() bool {
	s.name()
	s.skip()
	if len(s.p) == 0 || s.p[0] != '\'' && s.p[0] != '"' {
		return false
	}
	q := s.p[0]
	s.p = s.p[1:]
	if !s.take("||") || !s.take("(") || !s.take("select") || !s.projection(1) || !s.take("||") {
		return false
	}
	s.skip()
	if len(s.p) == 0 || s.p[0] != q {
		return false
	}
	s.p = s.p[1:]
	s.skip()
	return len(s.p) == 0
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

// A positive result establishes structure only. A database expression
// can have side effects and is never evaluated by this reader.
func (s *sqlScalarReader) expression(depth int) bool {
	if depth > 6 || !s.value(depth) {
		return false
	}
	for {
		if s.take("is") {
			s.take("not")
			if !(s.take("null") || s.take("true") || s.take("false")) {
				return false
			}
		} else {
			neg := s.take("not")
			switch {
			case s.take("between"):
				if !s.value(depth) || !s.take("and") || !s.value(depth) {
					return false
				}
			case s.take("in"):
				if !s.take("(") {
					return false
				}
				if s.take("select") {
					if !s.projection(depth + 1) {
						return false
					}
				} else if !s.list(depth + 1) {
					return false
				}
			case s.take("like") || s.take("regexp") || s.take("rlike"):
				if !s.value(depth) {
					return false
				}
			case neg:
				return false
			case s.take("<>") || s.take("!=") || s.take("<=") || s.take(">=") || s.take("=") || s.take("<") || s.take(">") ||
				s.take("and") || s.take("or") || s.take("xor") || s.take("div") || s.take("mod") || s.take("||") ||
				s.take("+") || s.take("*") || s.take("%") || s.single('-', '-') || s.single('/', '*'):
				if !s.value(depth) {
					return false
				}
			default:
				return true
			}
		}
		s.bound = true
	}
}

func (s *sqlScalarReader) single(c, comment byte) bool {
	s.skip()
	if len(s.p) == 0 || s.p[0] != c || len(s.p) > 1 && s.p[1] == comment {
		return false
	}
	s.p = s.p[1:]
	return true
}

func (s *sqlScalarReader) list(depth int) bool {
	for {
		if !s.expression(depth) {
			return false
		}
		if !s.take(",") {
			return s.take(")")
		}
	}
}

func (s *sqlScalarReader) value(depth int) bool {
	s.skip()
	if depth > 6 || len(s.p) == 0 {
		return false
	}
	if s.take("exists") {
		s.bound = true
		return s.take("(") && s.take("select") && s.projection(depth+1)
	}
	if s.take("case") {
		if !s.take("when") {
			if !s.value(depth+1) || !s.take("when") {
				return false
			}
		}
		for {
			if !s.expression(depth+1) || !s.take("then") || !s.expression(depth+1) {
				return false
			}
			if !s.take("when") {
				break
			}
		}
		if s.take("else") && !s.expression(depth+1) {
			return false
		}
		if !s.take("end") {
			return false
		}
		s.bound = true
		return true
	}
	if s.take("(") {
		if s.take("select") {
			return s.projection(depth + 1)
		}
		return s.expression(depth+1) && s.take(")")
	}
	if s.take("true") || s.take("false") || s.take("null") {
		return true
	}
	if s.take("~") || s.take("-") {
		return s.digits()
	}
	if len(s.p) >= 2 && s.p[0] == '0' && s.p[1]|32 == 'x' {
		s.p = s.p[2:]
		n := len(s.p)
		for len(s.p) > 0 && unhex(s.p[0]) >= 0 {
			s.p = s.p[1:]
		}
		return len(s.p) < n
	}
	if s.digits() {
		return true
	}
	if len(s.p) == 0 {
		return false
	}
	if q := s.p[0]; q == '\'' || q == '"' {
		s.p = s.p[1:]
		for len(s.p) > 0 && sqlNameByte(s.p[0]) {
			s.p = s.p[1:]
		}
		if len(s.p) == 0 || s.p[0] != q {
			return false
		}
		s.p = s.p[1:]
		return true
	}
	if s.take("@@") {
		return s.name()
	}
	// SELECT starts a projection inside parentheses above. Treating it
	// as a function here would bind an entire SQL statement as a call.
	if s.take("select") || !s.name() {
		return false
	}
	if !s.take("(") {
		return depth > 0 || s.allowColumn
	}
	s.bound = true
	if s.take("*") {
		return s.take(")")
	}
	return s.take(")") || s.list(depth+1)
}

func (s *sqlScalarReader) projection(depth int) bool {
	if depth > 6 {
		return false
	}
	star := s.take("*")
	if !star && !s.expression(depth) {
		return false
	}
	// A derived table may expose multiple columns to its parent.
	// Require an actual list, not a dangling comma or a free alias.
	for !star && depth > 1 && s.take(",") {
		if !s.expression(depth) {
			return false
		}
		alias := *s
		if alias.take("from") || alias.take("group") || alias.take("limit") {
			continue
		}
		if s.take("as") {
			if !s.name() {
				return false
			}
		} else {
			s.name()
		}
	}
	if s.take("from") {
		if s.take("(") {
			if !s.take("select") || !s.projection(depth+1) {
				return false
			}
			s.take("as")
			if !s.name() {
				return false
			}
		} else if !s.name() || s.take(".") && !s.name() {
			return false
		}
		s.bound = true
		if s.take("where") && !s.expression(depth+1) {
			return false
		}
		if s.take("group") && (!s.take("by") || !(s.name() || s.digits())) {
			return false
		}
	} else if star {
		return false
	}
	if s.take("limit") {
		if !s.digits() {
			return false
		}
		s.bound = true
	}
	if !s.take(")") {
		return false
	}
	s.queries++
	return true
}
