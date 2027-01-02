package secvec

import "github.com/yaklang/minirehs/ragel"

var respCommandPrefix = func() *ragel.ASCIIClassifier {
	c, err := ragel.CompileASCIIClassifier([]string{
		`(?i:keys|flushall|flushdb|config|evalsha|eval|slaveof|replicaof|module|script)`,
	}, 256)
	if err != nil {
		panic(err)
	}
	return c
}()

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
	return literalEvidence{}.nosqlScalarMasked(b, nil)
}

func (facts literalEvidence) nosqlScalarMasked(b []byte, m *[4]uint64) scalarProof {
	b = trimScalar(b)
	if len(b) < 8 || len(b) > maxProofBytes {
		return scalarProof{}
	}
	c0 := b[0] | 32
	if (b[0] == '*' || c0 == 'e' || c0 == 's') &&
		(m == nil || m[0]&(1<<' '|1<<'\t'|1<<'$') != 0) && redisCommandScalar(b) {
		return scalarProof{ClassNoSQLiLDAPi, "redis_script_eval"}
	}
	if (m == nil ||
		(m[0]&(1<<'\''|1<<'"') != 0 && (maskHas(m, ';') || maskHas(m, '|'))) ||
		(c0 == 't' && m[0]&(1<<'.'|1<<'(') == (1<<'.'|1<<'('))) && mongoWhereBreakout(b) {
		return scalarProof{ClassNoSQLiLDAPi, "mongo_js_breakout"}
	}
	wantEndpoint := b[0] == '_' || (m == nil || (maskHas(m, '$') && m[0]&(1<<'\''|1<<'"') != 0))
	wantFragment := len(b) >= 24 &&
		(m == nil || (m[0]&(1<<' '|1<<'.') == (1<<' '|1<<'.') &&
			m[1]&(1<<('{'&63)|1<<('}'&63)) == (1<<('{'&63)|1<<('}'&63)) &&
			maskLetter(m, 'f') && maskLetter(m, 'g') && maskLetter(m, 'm')))
	if !wantEndpoint && !wantFragment {
		return scalarProof{}
	}
	terms := facts.maskedTerms(endpointTerms, b, m)
	if wantEndpoint && nosqlEndpointOrEmbeddedOp(b, terms) {
		return scalarProof{ClassNoSQLiLDAPi, "nosql_operator_filter"}
	}
	if wantFragment && terms.has(fragmentName) && terms.has(fragmentSpread) && graphqlCyclicFragments(b) {
		return scalarProof{ClassNoSQLiLDAPi, "graphql_fragment_cycle"}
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
	return fastSeekTokenAnyFold(hay, needle) >= 0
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
				if bits, end := respCommandPrefix.LongestPrefix(p); bits != 0 {
					tail := p[end:]
					if len(tail) == 0 || tail[0] == '\r' || tail[0] == '\n' || tail[0] == '\\' {
						return true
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

// Both consumers share the same complete spelling. The structural
// conditions and their precedence are independent of the term set.
const (
	endpointOpen = iota
	endpointOperator
	endpointArgument
	fragmentName
	fragmentSpread
)

var endpointTerms = compileTermGroups([][]string{
	endpointOpen:     {"{'$"},
	endpointOperator: {"'$regex'", "'$ne'", "'$gt'", "'$where'"},
	endpointArgument: {`"$ne"`, `\"$ne\"`, `"$gt"`, `\"$gt\"`, `"$regex"`, `\"$regex\"`, `"$where"`, `\"$where\"`},
	fragmentName:     {"fragment "},
	fragmentSpread:   {"..."},
})

func nosqlEndpointOrEmbeddedOp(b []byte, terms matchedTerms) bool {
	if string(b) == "_search?q=*:*" ||
		sliceHasPrefixASCII(b, "_users/_all_docs?include_docs=true") ||
		sliceHasPrefixASCII(b, "_all_docs?include_docs=true&limit=") {
		return true
	}
	if terms.has(endpointOpen) && terms.has(endpointOperator) {
		return true
	}
	return terms.has(endpointArgument) &&
		(b[0] == '{' || sliceHasPrefixASCII(b, "query ") || sliceHasPrefixASCII(b, "query{") || sliceHasPrefixASCII(b, "mutation ")) &&
		findByte(b, '(') > 0 && findByte(b, ')') > 0
}

func nextGraphQLToken(b []byte) (tok, rest []byte) {
	for len(b) > 0 {
		c := b[0]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ',' {
			b = b[1:]
			continue
		}
		if c == '#' {
			for len(b) > 0 && b[0] != '\n' && b[0] != '\r' {
				b = b[1:]
			}
			continue
		}
		if c == '"' {
			i := 1
			for i < len(b) {
				if b[i] == '\\' {
					i += 2
					continue
				}
				if b[i] == '"' {
					i++
					break
				}
				i++
			}
			return b[:min(i, len(b))], b[min(i, len(b)):]
		}
		if len(b) >= 3 && b[0] == '.' && b[1] == '.' && b[2] == '.' {
			return b[:3], b[3:]
		}
		if isASCIIAlphaByte(c) || c == '_' {
			i := 1
			for i < len(b) && sqlNameByte(b[i]) {
				i++
			}
			return b[:i], b[i:]
		}
		return b[:1], b[1:]
	}
	return nil, nil
}

// graphqlCyclicFragments checks GraphQL §5.5.2.2 fragment spread acyclicity
// using a bounded 8-node adjacency bitmask without heap allocation.
func graphqlCyclicFragments(b []byte) bool {
	type spreadEdge struct {
		from   uint8
		target []byte
	}
	var names [8][]byte
	var spreads [16]spreadEdge
	fragCount, spCount := 0, 0
	curFrag, braceDepth := -1, 0
	rem := b
	for steps := 0; len(rem) > 0 && steps < 256; steps++ {
		var tok []byte
		tok, rem = nextGraphQLToken(rem)
		if len(tok) == 0 {
			break
		}
		switch {
		case len(tok) == 1 && tok[0] == '{':
			braceDepth++
		case len(tok) == 1 && tok[0] == '}':
			if braceDepth == 0 {
				return false
			}
			braceDepth--
			if braceDepth == 0 {
				curFrag = -1
			}
		case braceDepth == 0 && string(tok) == "fragment":
			var fragName, kwOn, typeName, openBrace []byte
			fragName, rem = nextGraphQLToken(rem)
			kwOn, rem = nextGraphQLToken(rem)
			typeName, rem = nextGraphQLToken(rem)
			if len(fragName) == 0 || !isASCIIAlphaByte(fragName[0]) && fragName[0] != '_' ||
				string(kwOn) != "on" || string(fragName) == "on" ||
				len(typeName) == 0 || !isASCIIAlphaByte(typeName[0]) && typeName[0] != '_' {
				return false
			}
			for len(rem) > 0 {
				openBrace, rem = nextGraphQLToken(rem)
				if len(openBrace) == 0 {
					return false
				}
				if len(openBrace) == 1 && openBrace[0] == '@' {
					_, rem = nextGraphQLToken(rem)
					continue
				}
				if len(openBrace) == 1 && openBrace[0] == '{' {
					break
				}
				return false
			}
			if fragCount >= len(names) {
				return false
			}
			names[fragCount] = fragName
			curFrag = fragCount
			fragCount++
			braceDepth = 1
		case curFrag >= 0 && braceDepth > 0 && string(tok) == "...":
			var target []byte
			target, rem = nextGraphQLToken(rem)
			if len(target) == 0 {
				return false
			}
			if string(target) == "on" {
				// Inline fragment (... on Type { ... }), not a named fragment spread.
				_, rem = nextGraphQLToken(rem)
				continue
			}
			if (isASCIIAlphaByte(target[0]) || target[0] == '_') && spCount < len(spreads) {
				spreads[spCount] = spreadEdge{from: uint8(curFrag), target: target}
				spCount++
			}
		}
	}
	if braceDepth != 0 || fragCount < 2 || spCount < 2 {
		return false
	}
	var adj [8]uint8
	for i := 0; i < spCount; i++ {
		e := spreads[i]
		for j := 0; j < fragCount; j++ {
			if len(names[j]) == len(e.target) && string(names[j]) == string(e.target) {
				adj[e.from] |= 1 << uint(j)
				break
			}
		}
	}
	for k := 0; k < fragCount; k++ {
		for i := 0; i < fragCount; i++ {
			if adj[i]&(1<<uint(k)) != 0 {
				adj[i] |= adj[k]
			}
		}
	}
	for i := 0; i < fragCount; i++ {
		if adj[i]&(1<<uint(i)) != 0 {
			return true
		}
	}
	return false
}

// log4jLookupProof recognizes a whole-scalar Log4j2 StrSubstitutor lookup
// expression (${<plugin>:<key>} or $${<plugin>:<key>} or nested ${${...}...}).
func log4jLookupProof(b []byte) scalarProof {
	b = trimScalar(b)
	if len(b) < 7 || len(b) > 512 {
		return scalarProof{}
	}
	if b[0] == '$' && len(b) > 2 && b[1] == '$' && b[2] == '{' {
		b = b[1:]
	}
	if len(b) < 7 || b[0] != '$' || b[1] != '{' || b[len(b)-1] != '}' {
		return scalarProof{}
	}
	depth := 1
	colonAt := -1
	nested := false
	for i := 2; i < len(b); i++ {
		c := b[i]
		if c <= ' ' || c == 0x7f {
			return scalarProof{}
		}
		switch {
		case c == '$' && i+1 < len(b) && b[i+1] == '{':
			nested = true
			depth++
			i++
		case c == '{':
			depth++
		case c == '}':
			depth--
			if depth == 0 && i != len(b)-1 {
				return scalarProof{}
			}
		case c == ':' && depth == 1 && colonAt < 0:
			colonAt = i
		}
	}
	if depth != 0 {
		return scalarProof{}
	}
	if nested && findByte(b[2:len(b)-1], ':') >= 0 {
		return scalarProof{ClassJNDI, "log4j_lookup"}
	}
	if colonAt <= 2 || colonAt+1 >= len(b)-1 {
		return scalarProof{}
	}
	plugin := b[2:colonAt]
	key := b[colonAt+1 : len(b)-1]
	if len(plugin) < 3 || len(plugin) > 12 || key[0] == '-' {
		return scalarProof{}
	}
	for _, c := range plugin {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) {
			return scalarProof{}
		}
	}
	if eqFoldASCII(plugin, "jndi") || eqFoldASCII(plugin, "ctx") ||
		eqFoldASCII(plugin, "log4j") || eqFoldASCII(plugin, "jvmrunargs") {
		return scalarProof{ClassJNDI, "log4j_lookup"}
	}
	return scalarProof{}
}
