package secvec

import "encoding/json"

// JSON members, paths and the arrows in program code are common on their
// own. A projection needs a comparison or a SQL-specific existence test.
// Each operator consumes its own operand before another operator may start.
func sqlDocumentPredicate(p []byte) bool {
	if len(p) < 8 || len(p) > maxNumericView || !isASCIIAlphaByte(p[0]) && p[0] != '_' {
		return false
	}
	s := sqlScalarReader{p: p}
	switch {
	case s.take("select"):
		if !s.take("*") || !s.take("from") || !s.documentTable() {
			return false
		}
	case s.take("json_value") || s.take("json_extract") || s.take("json_query") ||
		s.take("jsonb_path_query") || s.take("jsonb_path_query_first"):
		if !s.take("(") || !s.qualifiedName(false) || !s.take(",") || !s.documentPath() || !s.take(")") || !s.documentTest() {
			return false
		}
	default:
		if !s.qualifiedName(false) {
			return false
		}
		cast := s.take("::")
		if cast && !(s.take("jsonb") || s.take("json")) {
			return false
		}
		switch {
		case s.take("@>") || s.take("<@"):
			if !s.documentLiteral() {
				return false
			}
		case cast && s.take("?"):
			if !s.stringArgument() {
				return false
			}
		default:
			if !s.documentSteps() || !s.documentTest() {
				return false
			}
		}
	}
	s.skip()
	return len(s.p) == 0
}

func (s *sqlScalarReader) documentSteps() bool {
	for n := 0; ; n++ {
		hash := s.take("#>")
		if !hash && !s.take("->") {
			return n > 0
		}
		if n >= 8 {
			return false
		}
		// The optional text projection is part of the same operator.
		text := len(s.p) > 0 && s.p[0] == '>'
		if text {
			s.p = s.p[1:]
		}
		if hash {
			b, ok := s.literal()
			if !ok || len(b) < 3 || b[0] != '{' || b[len(b)-1] != '}' {
				return false
			}
		} else if !s.ordinal() && !s.stringArgument() {
			return false
		}
		if text {
			return true
		}
	}
}

func (s *sqlScalarReader) documentTest() bool {
	if s.take("is") {
		s.take("not")
		return s.take("null")
	}
	if !s.comparison() {
		return false
	}
	s.skip()
	if len(s.p) > 0 && s.p[0] == '\'' {
		_, ok := s.literal()
		return ok
	}
	return s.ordinal() || s.take("true") || s.take("false")
}

func (s *sqlScalarReader) documentLiteral() bool {
	b, ok := s.literal()
	return ok && len(b) > 1 && (b[0] == '{' || b[0] == '[') && json.Valid(b)
}

func (s *sqlScalarReader) documentPath() bool {
	b, ok := s.literal()
	return ok && len(b) > 0 && b[0] == '$' && (len(b) == 1 || b[1] == '.' || b[1] == '[')
}

func (s *sqlScalarReader) documentTable() bool {
	if !s.take("json_table") || !s.take("(") {
		return false
	}
	s.skip()
	if len(s.p) > 0 && s.p[0] == '\'' {
		if !s.documentLiteral() {
			return false
		}
	} else if !s.qualifiedName(false) {
		return false
	}
	if !s.take(",") || !s.documentPath() || !s.take("columns") || !s.take("(") {
		return false
	}
	for {
		if !s.name() || !s.name() || !s.take("path") || !s.documentPath() {
			return false
		}
		if !s.take(",") {
			break
		}
	}
	if !s.take(")") || !s.take(")") {
		return false
	}
	s.take("as")
	return s.name()
}
