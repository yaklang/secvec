package secvec

// The leading operand belongs to the same field as the following clause.
// A number, an isolated page size or a standalone report clause cannot
// establish this relationship. No text after a completed production is
// discarded. A paging clause does not imply a DML operation.
func numericContinuation(p []byte, terminated bool) bool {
	s := sqlScalarReader{p: p}
	quoted := false
	if s.take("(") {
		if !s.take("select") || !s.ordinal() || !s.take(")") {
			return false
		}
	} else if !s.ordinal() {
		return false
	}
	if terminated && len(s.p) > 0 && (s.p[0] == '\'' || s.p[0] == '"') {
		s.p = s.p[1:]
		quoted = true
	}
	if len(s.p) == 0 || !trimWSLUT[s.p[0]] && s.p[0] != ';' {
		return false
	}
	switch {
	case s.take(";"):
		if !s.followingStatement() {
			return false
		}
		s.take(";")
	case quoted:
		return false
	case s.take("and") || s.take("or") || s.take("xor"):
		if !s.qualifiedName(true) || !s.arguments() || !s.comparison() || !s.value(0) {
			return false
		}
	case s.take("limit"):
		if !s.ordinal() {
			return false
		}
		if !s.take("percent") && (!(s.take(",") || s.take("offset")) || !s.ordinal()) {
			return false
		}
	case s.take("offset"):
		if !s.ordinal() || !s.rows() || !s.take("fetch") || !(s.take("next") || s.take("first")) ||
			!s.ordinal() || !s.rows() || !s.take("only") {
			return false
		}
	case s.take("order"):
		if !s.take("by") || !s.ordinal() {
			return false
		}
		if !s.take("asc") {
			s.take("desc")
		}
		if !s.take("nulls") || !(s.take("first") || s.take("last")) {
			return false
		}
	default:
		return false
	}
	s.skip()
	return len(s.p) == 0
}

func (s *sqlScalarReader) rows() bool { return s.take("row") || s.take("rows") }

func (s *sqlScalarReader) ordinal() bool {
	s.skip()
	n := len(s.p)
	return s.digits() && n-len(s.p) <= 20 && (len(s.p) == 0 || !sqlNameByte(s.p[0]))
}

// Keep identifiers, quoted data and named options in different roles.
// The reader never executes, interpolates or recursively decodes a value.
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

func (s *sqlScalarReader) arguments() bool {
	if !s.take("(") {
		return false
	}
	if s.take(")") {
		return true
	}
	for {
		opt := *s
		if opt.name() && opt.take("=") {
			s.p = s.p[len(s.p)-len(opt.p):]
		}
		if s.take("[") {
			if !s.stringArgument() {
				return false
			}
			for s.take(",") {
				if !s.stringArgument() {
					return false
				}
			}
			if !s.take("]") {
				return false
			}
		} else if len(s.p) > 0 && s.p[0] == '\'' {
			if _, ok := s.literal(); !ok {
				return false
			}
		} else if !s.value(1) {
			return false
		}
		if !s.take(",") {
			return s.take(")")
		}
	}
}

// A statement without a comment needs its own syntactic witness. Require
// an applied function, a data transfer with both endpoints, or a matched
// pair of extension commands. A semicolon and a verb alone are ambiguous.
func (s *sqlScalarReader) followingStatement() bool {
	switch {
	case s.take("select"):
		if s.take("*") && !s.take("from") {
			return false
		}
		return s.qualifiedName(false) && s.arguments()
	case s.take("copy"):
		if !s.qualifiedName(false) || !(s.take("from") || s.take("to")) {
			return false
		}
		s.take("program")
		return s.stringArgument()
	case s.take("bulk"):
		return s.take("insert") && s.qualifiedName(false) && s.take("from") && s.stringArgument()
	case s.take("install"):
		s.skip()
		name := s.p
		if !s.name() {
			return false
		}
		name = name[:len(name)-len(s.p)]
		if !s.take(";") || !s.take("load") {
			return false
		}
		s.skip()
		other := s.p
		return s.name() && eqFoldASCII(name, string(other[:len(other)-len(s.p)]))
	case s.take("load"):
		if !s.take("data") || !s.take("into") {
			return false
		}
		quoted := s.take("\x60")
		return s.qualifiedName(false) && (!quoted || s.take("\x60")) && s.take("from") && s.take("files") && s.arguments()
	}
	return false
}
