package secvec

// A comment marker establishes a right edge only outside an operand.
// Keep the original text for attribution. This does not remove comments
// from arbitrary input and is never used for a benign classification.
func sqlCommentEdge(b []byte) ([]byte, bool) {
	b = trimScalar(b)
	if len(b) > 2 && b[len(b)-1] == '-' && trimWSLUT[b[len(b)-2]] {
		b = trimScalar(b[:len(b)-1])
	}
	switch {
	case sliceHasSuffixASCII(b, "--"):
		return trimScalar(b[:len(b)-2]), true
	case sliceHasSuffixASCII(b, "/*"):
		return trimScalar(b[:len(b)-2]), true
	case len(b) > 0 && b[len(b)-1] == '#':
		return trimScalar(b[:len(b)-1]), true
	}
	return nil, false
}

// Bind the interruption to one scalar prefix. Keep captions, complete
// quoted strings, natural-language apostrophes and quoted log fields
// out of the grammar.
func interruptedValue(b []byte) bool {
	head, ok := sqlCommentEdge(b)
	if !ok || len(head) < 2 {
		return false
	}
	i := 0
	for i < len(head) && sqlNameByte(head[i]) {
		i++
	}
	qIdx := i
	escapedQuote := false
	if i == 0 && qIdx < len(head) && head[qIdx] == '\\' {
		qIdx++
		if qIdx < len(head) && head[qIdx] == '\\' {
			qIdx++
		}
		escapedQuote = true
	}
	if qIdx == len(head) || head[qIdx] != '\'' && head[qIdx] != '"' {
		return false
	}
	rest := trimScalar(head[qIdx+1:])
	if len(rest) != 0 && rest[0] == ')' {
		rest = trimScalar(rest[1:])
	}
	if len(rest) == 0 || len(rest) == 1 && rest[0] == '#' {
		return !escapedQuote && i >= 2 && i <= 64 && isASCIIAlphaByte(head[0]) && head[qIdx] == '\''
	}
	if len(rest) < 5 {
		return false
	}
	if rest[0] != ';' {
		// A bounded identifier may precede a complete predicate in
		// place of a decimal. Use the existing grammar from the quote.
		return !escapedQuote && i != 0 && isASCIIAlphaByte(head[0]) && interruptedSQL.Match(b[qIdx:])
	}
	rest = trimScalar(rest[1:])
	j := 0
	for j < len(rest) && isASCIIAlphaByte(rest[j]) {
		j++
	}
	if j == 0 || j == len(rest) || (!trimWSLUT[rest[j]] && rest[j] != '\'' && rest[j] != '"') {
		return false
	}
	switch {
	case eqFoldASCII(rest[:j], "select"), eqFoldASCII(rest[:j], "exec"), eqFoldASCII(rest[:j], "execute"),
		eqFoldASCII(rest[:j], "begin"), eqFoldASCII(rest[:j], "copy"), eqFoldASCII(rest[:j], "create"),
		eqFoldASCII(rest[:j], "call"), eqFoldASCII(rest[:j], "declare"), eqFoldASCII(rest[:j], "drop"),
		eqFoldASCII(rest[:j], "set"), eqFoldASCII(rest[:j], "update"), eqFoldASCII(rest[:j], "insert"),
		eqFoldASCII(rest[:j], "delete"), eqFoldASCII(rest[:j], "attach"):
	default:
		return false
	}
	return completeStatementBody(trimScalar(rest[j:]))
}

// A second statement must have content. Balance delimiters within each
// literal separately. The final comment cannot close a string.
func completeStatementBody(b []byte) bool {
	var quote byte
	depth := 0
	operand := false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if quote != 0 {
			if c == quote {
				if i+1 < len(b) && b[i+1] == quote {
					i++
				} else {
					quote = 0
				}
			} else if c == '\\' {
				if i+1 == len(b) || b[i+1] == quote || b[i+1] < ' ' {
					return false
				}
				i++
			}
			continue
		}
		if sqlNameByte(c) {
			operand = true
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '(':
			depth++
			if depth > 12 {
				return false
			}
		case ')':
			depth--
			if depth < 0 {
				return false
			}
		case ';':
			if depth != 0 || !operand {
				return false
			}
			if i+1 < len(b) {
				operand = false
			}
		case ' ', '\t', '\n', '\r', '.', ',', '*', '@', '=', ':', '+', '[', ']':
		default:
			return false
		}
	}
	return operand && depth == 0 && quote == 0
}

// Isolated capitalization changes are common in queries and identifiers.
// Require multiple case transitions in each of two distinct keywords,
// followed by a complete projection. Never count case in a column name.
func mixedQuery(p []byte) bool {
	if len(p) < 15 || !eqFoldASCII(p[:6], "select") || !alternatingSQL(p[:6]) {
		return false
	}
	for i := 7; i+4 < len(p); i++ {
		if trimWSLUT[p[i-1]] && trimWSLUT[p[i+4]] && eqFoldASCII(p[i:i+4], "from") && alternatingSQL(p[i:i+4]) {
			return obscuredQuery.Match(p)
		}
	}
	return false
}

func alternatingSQL(p []byte) bool {
	changes := 0
	for i := 1; i < len(p); i++ {
		if (p[i]^p[i-1])&32 != 0 {
			changes++
		}
	}
	return changes >= 2
}

// Only a literal, an interrupted name, or a supported clause can
// introduce a complete SQL scalar. Delimiters inside markup, a path,
// or a script property must not enroll that field in the SQL grammar.
func sqlOperationLead(p []byte) bool {
	if len(p) == 0 {
		return false
	}
	if jsonDigit(p[0]) || p[0] == '\'' || p[0] == '"' {
		return true
	}
	if p[0] == '\\' {
		k := 1
		if k < len(p) && p[k] == '\\' {
			k++
		}
		return k < len(p) && (p[k] == '\'' || p[k] == '"')
	}
	if p[0] == '(' {
		rest := trimScalar(p[1:])
		return len(rest) >= 6 && eqFoldASCII(rest[:6], "select") && (len(rest) == 6 || !sqlNameByte(rest[6]))
	}
	if !isASCIIAlphaByte(p[0]) && p[0] != '_' {
		return false
	}
	i := 1
	for i < len(p) && sqlNameByte(p[i]) {
		i++
	}
	if i == len(p) {
		return false
	}
	if p[i] == '\'' || p[i] == '"' {
		return true
	}
	if !trimWSLUT[p[i]] && p[i] != '/' {
		return false
	}
	switch i {
	case 2:
		return eqFoldASCII(p[:i], "or")
	case 3:
		return eqFoldASCII(p[:i], "and") || eqFoldASCII(p[:i], "xor")
	case 4:
		return eqFoldASCII(p[:i], "exec") || eqFoldASCII(p[:i], "call") || eqFoldASCII(p[:i], "drop")
	case 5:
		return eqFoldASCII(p[:i], "union")
	case 6:
		return eqFoldASCII(p[:i], "select") || eqFoldASCII(p[:i], "delete") || eqFoldASCII(p[:i], "insert")
	case 7:
		return eqFoldASCII(p[:i], "execute")
	}
	return false
}

func interruptedTransport(raw []byte) bool {
	buf := numericViewPool.Get().(*[maxNumericView]byte)
	n, _, ok := decodePercentIntoMasked(raw, buf[:])
	ok = ok && (interruptedSQL.Match(buf[:n]) || mixedQuery(buf[:n]) || splitProjection(buf[:n]) ||
		decodedSplitProjection(buf[:n]))
	clear(buf[:n])
	numericViewPool.Put(buf)
	return ok
}

// Preserve the operation on a transformed track. A true and a false
// comparison share the predicate feature, neither is a SELECT/FROM.
type sqlTransportRole uint8

const (
	noSQLRole sqlTransportRole = iota
	predicateSQLRole
	ordinalSQLRole
	fragmentSQLRole
)

// A transport escape is not itself SQL syntax. Require the same
// interruption, relation or altered statement as on the original track.
// Use private scratch so regexp never retains an HTTP field buffer.
func transportedSQL(p []byte, obscured bool) bool {
	return transportSQLRole(p, obscured) != noSQLRole
}

func transportSQLRole(p []byte, obscured bool) sqlTransportRole {
	p = trimScalar(p)
	if len(p) > 1 && (p[0] == '-' || p[0] == '+') && jsonDigit(p[1]) {
		p = p[1:]
	}
	if len(p) < 4 || len(p) > maxNumericView || !sqlOperationLead(p) {
		return noSQLRole
	}
	buf := numericViewPool.Get().(*[maxNumericView]byte)
	n := copy(buf[:], p)
	b := buf[:n]
	var role sqlTransportRole
	switch {
	case jsonDigit(b[0]) && numericView.Match(b):
		role = predicateSQLRole
	case jsonDigit(b[0]) && ordinalView.Match(b):
		role = ordinalSQLRole
	default:
		clause, _ := interruptedClause(b)
		if clause || interruptedValue(b) || interruptedSQL.Match(b) || (b[0] == '(' && scalarSubquery(b)) || obscured && obscuredQuery.Match(b) {
			role = fragmentSQLRole
		}
	}
	clear(b)
	numericViewPool.Put(buf)
	return role
}
