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
	if !trimWSLUT[s.p[0]] {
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
	if len(s.p) < 2 || !trimWSLUT[s.p[0]] {
		return false, false
	}
	s.skip()
	if len(s.p) == 0 {
		return false, false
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
