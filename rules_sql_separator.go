package secvec

// A pair of identical separators flanking a boolean connector can be
// interpreted as spacing in a single numeric comparison. A lone line
// ending, CRLF or trailing label cannot be used to concatenate records.
func carriageReturnPredicate(p []byte) bool {
	s := sqlScalarReader{p: p}
	return s.ordinal() && s.take("\r") && (s.take("and") || s.take("or") || s.take("xor")) && s.take("\r") &&
		s.ordinal() && s.comparison() && s.ordinal() && len(s.p) == 0
}

// Only an explicit, closed separator can interrupt a reserved word.
// Preserve ordinary spaces between identifiers. Never stitch two plain
// words together just because a normalized view contains a gap.
func (s *sqlScalarReader) separator() bool {
	if len(s.p) < 4 || s.p[0] != '/' || s.p[1] != '*' || s.p[2] == '!' || s.p[2] == '+' {
		return false
	}
	for i := 2; i < len(s.p)-1; i++ {
		switch s.p[i] {
		case '*':
			if s.p[i+1] != '/' {
				return false
			}
			s.p = s.p[i+2:]
			return true
		case 0, '/', '\n', '\r':
			return false
		}
	}
	return false
}

func (s *sqlScalarReader) splitKeyword(word string) bool {
	s.skip()
	s.separator()
	s.skip()
	altered := false
	for i := 0; i < len(word); i++ {
		if i > 0 && (s.separator() || s.takeBreak()) {
			altered = true
		}
		if len(s.p) == 0 || s.p[0]|32 != word[i] {
			return false
		}
		s.p = s.p[1:]
	}
	return altered && len(s.p) > 0 && (s.p[0] == '/' || trimWSLUT[s.p[0]])
}

func (s *sqlScalarReader) takeBreak() bool {
	if len(s.p) == 0 || s.p[0] != '\r' && s.p[0] != '\n' {
		return false
	}
	s.p = s.p[1:]
	return true
}

func splitProjection(p []byte) bool {
	if len(p) < 16 || len(p) > maxNumericView || !jsonDigit(p[0]) && p[0]|32 != 'u' {
		return false
	}
	s := sqlScalarReader{p: p}
	if jsonDigit(p[0]) && !s.ordinal() || !s.splitKeyword("union") || !s.splitKeyword("select") {
		return false
	}
	s.skip()
	s.separator()
	if !s.ordinal() && !s.name() {
		return false
	}
	if s.take("(") && !s.take(")") {
		return false
	}
	s.skip()
	return len(s.p) == 0
}

// The normal track replaces internal comments with spaces. Restore
// at most one more percent layer, only for this closed positive grammar.
func decodedSplitProjection(p []byte) bool {
	if len(p) < 16 || !jsonDigit(p[0]) && p[0]|32 != 'u' {
		return false
	}
	var buf [maxNumericView]byte
	n, _, ok := decodePercentIntoMasked(p, buf[:])
	return ok && n < len(p) && splitProjection(buf[:n])
}
