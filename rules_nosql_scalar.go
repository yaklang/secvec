package secvec

// Single-pass bounded recognizers for server-side NoSQL script evaluation,
// MongoDB $where JavaScript breakouts, RESP frames, and embedded operator queries.
// Must remain free of bytes imports and imperative strings rescans.

func jsFunctionLiteral(quoted []byte) bool {
	v := trimScalar(unquoteOperand(quoted))
	if len(v) < 10 || !eqFoldASCII(v[:8], "function") {
		return false
	}
	return v[8] == '(' || v[8] == ' ' || v[8] == '\t'
}

func nosqlScalarProof(b []byte) scalarProof {
	return nosqlScalarMasked(b, nil)
}

func nosqlScalarMasked(b []byte, m *[4]uint64) scalarProof {
	b = trimScalar(b)
	if len(b) < 8 || len(b) > maxProofBytes {
		return scalarProof{}
	}
	if redisCommandScalar(b) {
		return scalarProof{ClassNoSQLiLDAPi, "redis_script_eval"}
	}
	if mongoWhereBreakout(b) {
		return scalarProof{ClassNoSQLiLDAPi, "mongo_js_breakout"}
	}
	if (m == nil || b[0] == '_' || maskHas(m, '$')) && nosqlEndpointOrEmbeddedOp(b) {
		return scalarProof{ClassNoSQLiLDAPi, "nosql_operator_filter"}
	}
	return scalarProof{}
}

func skipHorizontalWS(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\t') {
		b = b[1:]
	}
	return b
}

func containsFoldSlice(hay []byte, needle string) bool {
	if len(needle) == 0 || len(hay) < len(needle) {
		return false
	}
	limit := len(hay) - len(needle)
	c0 := asciiLowerLUT[needle[0]]
	for i := 0; i <= limit; i++ {
		if asciiLowerLUT[hay[i]] == c0 && eqFoldASCII(hay[i:i+len(needle)], needle) {
			return true
		}
	}
	return false
}

func takeQuotedSpan(b []byte) (inner, rest []byte, ok bool) {
	if len(b) < 2 || (b[0] != '"' && b[0] != '\'') {
		return nil, nil, false
	}
	q := b[0]
	for i := 1; i < len(b); i++ {
		if b[i] == '\\' {
			i++
			continue
		}
		if b[i] == q {
			return b[1:i], b[i+1:], true
		}
	}
	return nil, nil, false
}

func hasRedisLuaSink(script []byte) bool {
	return containsFoldSlice(script, "redis.call") ||
		containsFoldSlice(script, "redis.pcall") ||
		containsFoldSlice(script, "os.execute") ||
		containsFoldSlice(script, "io.popen") ||
		containsFoldSlice(script, "loadstring")
}

func redisCommandScalar(b []byte) bool {
	// 1. RESP bulk array frame: *<digits>\r\n$<digits>\r\n<CMD> (raw or \r\n literal)
	if b[0] == '*' && len(b) >= 10 && jsonDigit(b[1]) {
		p := b[1:]
		for len(p) > 0 && jsonDigit(p[0]) {
			p = p[1:]
		}
		p, ok := consumeCRLFOrEscaped(p)
		if ok && len(p) > 2 && p[0] == '$' && jsonDigit(p[1]) {
			p = p[1:]
			for len(p) > 0 && jsonDigit(p[0]) {
				p = p[1:]
			}
			p, ok = consumeCRLFOrEscaped(p)
			if ok {
				for _, cmd := range [...]string{"keys", "flushall", "flushdb", "config", "eval", "evalsha", "slaveof", "replicaof", "module", "script"} {
					if len(p) >= len(cmd) && eqFoldASCII(p[:len(cmd)], cmd) {
						tail := p[len(cmd):]
						if len(tail) == 0 || tail[0] == '\r' || tail[0] == '\n' || tail[0] == '\\' {
							return true
						}
					}
				}
			}
		}
	}

	// 2. EVAL "<lua>" <numkeys> ...
	if len(b) > 12 && eqFoldASCII(b[:4], "eval") && (b[4] == ' ' || b[4] == '\t') {
		p := skipHorizontalWS(b[5:])
		script, rest, ok := takeQuotedSpan(p)
		if !ok || !hasRedisLuaSink(script) {
			return false
		}
		rest = skipHorizontalWS(rest)
		return len(rest) > 0 && jsonDigit(rest[0])
	}

	// 3. EVALSHA <40-hex> <numkeys> ... OR EVALSHA <ident> "<lua>"
	if len(b) > 16 && eqFoldASCII(b[:7], "evalsha") && (b[7] == ' ' || b[7] == '\t') {
		p := skipHorizontalWS(b[8:])
		tok, rest, ok := takeSpaceToken(p)
		if !ok {
			return false
		}
		rest = skipHorizontalWS(rest)
		if len(tok) == 40 && isHexSlice(tok) {
			return len(rest) > 0 && jsonDigit(rest[0])
		}
		script, _, ok := takeQuotedSpan(rest)
		return ok && hasRedisLuaSink(script)
	}

	// 4. SCRIPT LOAD "<lua>"
	if len(b) > 16 && eqFoldASCII(b[:6], "script") && (b[6] == ' ' || b[6] == '\t') {
		p := skipHorizontalWS(b[7:])
		if len(p) > 6 && eqFoldASCII(p[:4], "load") && (p[4] == ' ' || p[4] == '\t') {
			q := skipHorizontalWS(p[5:])
			script, rest, ok := takeQuotedSpan(q)
			return ok && len(trimScalar(rest)) == 0 && hasRedisLuaSink(script)
		}
	}

	// 5. SET <key> "\r\nFLUSHALL\r\n" (CRLF Redis command smuggling inside value)
	if len(b) > 14 && eqFoldASCII(b[:3], "set") && (b[3] == ' ' || b[3] == '\t') {
		p := skipHorizontalWS(b[4:])
		_, rest, ok := takeSpaceToken(p)
		if ok {
			val, tail, qok := takeQuotedSpan(skipHorizontalWS(rest))
			if qok && len(trimScalar(tail)) == 0 &&
				(containsFoldSlice(val, `\r\nflushall`) || containsFoldSlice(val, "\r\nflushall") ||
					containsFoldSlice(val, `\r\nconfig `) || containsFoldSlice(val, "\r\nconfig ")) {
				return true
			}
		}
	}
	return false
}

func consumeCRLFOrEscaped(b []byte) ([]byte, bool) {
	if len(b) >= 2 && b[0] == '\r' && b[1] == '\n' {
		return b[2:], true
	}
	if len(b) >= 1 && b[0] == '\n' {
		return b[1:], true
	}
	if len(b) >= 4 && b[0] == '\\' && (b[1]|32) == 'r' && b[2] == '\\' && (b[3]|32) == 'n' {
		return b[4:], true
	}
	return nil, false
}

func takeSpaceToken(b []byte) (tok, rest []byte, ok bool) {
	i := 0
	for i < len(b) && b[i] != ' ' && b[i] != '\t' {
		i++
	}
	if i == 0 || i == len(b) {
		return nil, nil, false
	}
	return b[:i], b[i:], true
}

func isHexSlice(b []byte) bool {
	for _, c := range b {
		if !isHexChar(c) {
			return false
		}
	}
	return len(b) > 0
}

func mongoWhereBreakout(b []byte) bool {
	// Prototype constructor breakout: this.constructor.constructor("return process")()
	if sliceHasPrefixASCII(b, "this.constructor.constructor(") && containsFoldSlice(b, "return process") {
		return true
	}
	p := b
	for len(p) > 0 && sqlNameByte(p[0]) {
		p = p[1:]
	}
	if len(p) < 10 || (p[0] != '\'' && p[0] != '"') {
		return false
	}
	q := p[0]
	p = skipHorizontalWS(p[1:])
	// Form A: '; return true; //   or   '; return true; var x='
	if len(p) > 10 && p[0] == ';' {
		p = skipHorizontalWS(p[1:])
		if len(p) >= 7 && eqFoldASCII(p[:6], "return") && (p[6] == ' ' || p[6] == '\t') {
			p = skipHorizontalWS(p[7:])
			switch {
			case len(p) >= 4 && eqFoldASCII(p[:4], "true"):
				p = p[4:]
			case len(p) >= 1 && p[0] == '1':
				p = p[1:]
			default:
				return false
			}
			p = skipHorizontalWS(p)
			if len(p) > 0 && p[0] == ';' {
				p = skipHorizontalWS(p[1:])
				return len(p) == 0 || sliceHasPrefixASCII(p, "//") ||
					(len(p) >= 5 && eqFoldASCII(p[:3], "var") && (p[3] == ' ' || p[3] == '\t') && p[len(p)-1] == q)
			}
		}
		return false
	}
	// Form B: ' || '1'=='1   or   admin' || 'a'=='a   or   admin' || true || '
	if q == '\'' && len(p) >= 8 && p[0] == '|' && p[1] == '|' {
		p = skipHorizontalWS(p[2:])
		if len(p) >= 6 && eqFoldASCII(p[:4], "true") {
			p = skipHorizontalWS(p[4:])
			return len(p) >= 3 && p[0] == '|' && p[1] == '|' && skipHorizontalWS(p[2:])[0] == '\''
		}
		if len(p) >= 7 && p[0] == '\'' {
			end := findByte(p[1:], '\'')
			if end > 0 && end <= 16 {
				lhs := p[1 : 1+end]
				r := skipHorizontalWS(p[2+end:])
				if len(r) >= 3 && r[0] == '=' && r[1] == '=' {
					r = r[2:]
					if len(r) > 0 && r[0] == '=' {
						r = r[1:]
					}
					r = skipHorizontalWS(r)
					if len(r) == 1+len(lhs) && r[0] == '\'' && equalRawPrefix(r[1:], lhs) {
						return true
					}
				}
			}
		}
	}
	return false
}

func nosqlEndpointOrEmbeddedOp(b []byte) bool {
	if string(b) == "_search?q=*:*" ||
		sliceHasPrefixASCII(b, "_users/_all_docs?include_docs=true") ||
		sliceHasPrefixASCII(b, "_all_docs?include_docs=true&limit=") {
		return true
	}
	// Single-quoted Mongo query operator in query/form pair: {'$regex':'^a'}&sort=$where
	if containsFoldSlice(b, "{'$") && (containsFoldSlice(b, "'$regex'") || containsFoldSlice(b, "'$ne'") || containsFoldSlice(b, "'$gt'") || containsFoldSlice(b, "'$where'")) {
		return true
	}
	// GraphQL query embedding MongoDB operators in arguments:
	// e.g. query { login(username:{"$ne":null}) { token } } or users(where:"{\"$gt\":\"\"}")
	if (b[0] == '{' || sliceHasPrefixASCII(b, "query ") || sliceHasPrefixASCII(b, "query{") || sliceHasPrefixASCII(b, "mutation ")) &&
		findByte(b, '(') > 0 && findByte(b, ')') > 0 {
		for _, op := range [...]string{`"$ne"`, `\"$ne\"`, `"$gt"`, `\"$gt\"`, `"$regex"`, `\"$regex\"`, `"$where"`, `\"$where\"`} {
			if containsFoldSlice(b, op) {
				return true
			}
		}
	}
	return false
}
