package secvec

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
	if i == 0 || i > 64 || i == len(head) || head[i] != '\'' && head[i] != '"' {
		return false, false
	}
	numeric := jsonDigit(head[0])
	if numeric && (i > 20 || !decimalWord(head[:i])) {
		return false, false
	}
	s := sqlScalarReader{p: head[i+1:]}
	if len(s.p) > 0 && s.p[0] == ')' {
		s.p = s.p[1:]
	}
	if len(s.p) == 0 {
		// A numeric quote and a line comment must both be present.
		return numeric && stop && head[i] == '\'' && !sliceHasSuffixASCII(trimScalar(b), "/*"), false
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
