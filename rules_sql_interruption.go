package secvec

import "github.com/yaklang/secvec/internal/fieldplan"

// Bind an interrupted scalar to the clause immediately following its
// closing quote. No term may consume a comment or another input field.
// A bare numeric comparison after an alphabetic prefix still requires
// a terminal comment, unlike a pair of closed, quoted operands.
func interruptedClause(b []byte) (ok, transformed bool) {
	if len(b) < 3 || len(b) > maxNumericView {
		return false, false
	}
	head, stop := sqlCommentEdge(b)
	// A comment opener can itself be followed by delimiter punctuation.
	// Consume only an adjacent, bounded run. Do not discard prose beyond
	// a comment, trim through a quoted value or join two operands.
	if stop {
		for j := 1; j < 4 && (sliceHasSuffixASCII(head, "--") || sliceHasSuffixASCII(head, "/*")); j++ {
			head = trimScalar(head[:len(head)-2])
		}
	}
	if !stop {
		head = trimScalar(b)
		// An unexpanded form space is meaningful only immediately
		// after the terminal line delimiter.
		if sliceHasSuffixASCII(head, "--+") {
			head, stop = trimScalar(head[:len(head)-3]), true
		}
	}
	if len(head) >= 10 && (jsonDigit(head[0]) || head[0] == '(') && numericContinuation(head, stop) {
		return true, false
	}
	i := 0
	for i < len(head) && sqlNameByte(head[i]) {
		i++
	}
	escapedQuote := false
	qIdx := i
	if stop && i == 0 && qIdx < len(head) && head[qIdx] == '\\' {
		qIdx++
		if qIdx < len(head) && head[qIdx] == '\\' {
			qIdx++
		}
		escapedQuote = true
	}
	if i > 64 || qIdx == len(head) || head[qIdx] != '\'' && head[qIdx] != '"' {
		return false, false
	}
	if !stop && i >= 2 && i <= 32 && isASCIIAlphaByte(head[0]) && head[qIdx] == '\'' && closedIdentifierCommentTail(head[qIdx+1:]) {
		return true, false
	}
	if i == 0 && !stop {
		return false, false
	}
	numeric := i > 0 && jsonDigit(head[0])
	if numeric && (i > 20 || !fieldplan.TokenUnit(head[:i]).HasAny(fieldplan.UnitDecimal)) {
		return false, false
	}
	s := sqlScalarReader{p: head[qIdx+1:], allowColumn: stop}
	if len(s.p) > 0 && s.p[0] == ')' {
		s.p = s.p[1:]
	}
	if len(s.p) == 0 {
		// A numeric quote and a line comment must both be present.
		return !escapedQuote && numeric && stop && head[qIdx] == '\'' && !sliceHasSuffixASCII(trimScalar(b), "/*"), false
	}
	if !s.relationGap() {
		return false, false
	}
	if stop && numeric && (s.take("asc") || s.take("desc")) {
		s.skip()
		return len(s.p) == 0, false
	}
	if !s.take("and") && !s.take("or") && !s.take("xor") {
		// Public ROT13 transfer spellings of the boolean terminals.
		// Do not rewrite literal data or infer arbitrary substitutions.
		if !s.take("naq") && !s.take("be") && !s.take("kbe") {
			return false, false
		}
		transformed = true
	}
	if !s.relationGap() || len(s.p) == 0 {
		return false, false
	}
	if i == 0 && !escapedQuote {
		return false, false
	}
	if stop && jsonDigit(s.p[0]) && !transformed {
		return s.integerRelations(), false
	}
	if s.p[0] == '\'' || s.p[0] == '"' {
		quote := s.p[0]
		if !s.value(0) || !(s.take("<>") || s.take("!=") || s.take("<=") || s.take(">=") || s.take("=") || s.take(">") || s.take("<")) {
			return false, false
		}
		s.skip()
		if len(s.p) == 0 || s.p[0] != quote || !s.value(0) {
			return false, false
		}
	} else if !stop || !(isASCIIAlphaByte(s.p[0]) || s.p[0] == '(') || !s.expression(0) || !s.bound && s.queries == 0 {
		return false, false
	}
	s.skip()
	return len(s.p) == 0, transformed
}

// The caller has established a value boundary, a boolean connector and
// the end of the clause. Require an entire typed comparison on each
// side of every further connector. The constants need not be equal.
func (s *sqlScalarReader) integerRelations() bool {
	for {
		if !s.ordinal() || !s.comparison() || !s.ordinal() {
			return false
		}
		if len(s.p) == 0 {
			return true
		}
		if !s.relationGap() || !(s.take("and") || s.take("or") || s.take("xor")) || !s.relationGap() {
			return false
		}
	}
}

func (s *sqlScalarReader) relationGap() bool {
	n := len(s.p)
	s.skip()
	for s.separator() {
		s.skip()
	}
	return len(s.p) < n
}

func closedIdentifierCommentTail(b []byte) bool {
	if len(b) < 5 || len(b) > 36 || b[0] != '/' || b[1] != '*' || b[len(b)-2] != '*' || b[len(b)-1] != '/' {
		return false
	}
	inner := b[2 : len(b)-2]
	for _, c := range inner {
		if !sqlNameByte(c) {
			return false
		}
	}
	return true
}
