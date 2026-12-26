package secvec

import "github.com/yaklang/minirehs/ragel"

// Single-pass bounded recognizers for JSON parser-differential anomalies:
// excessive nesting, oversized keys, cyclic Schema bombs, non-RFC 8259 numbers,
// privilege-scoped JSON5 comments/trailing-commas/single-quotes, control-byte
// key/privilege collisions, and bracket-mismatch differentials.
// Must remain free of bytes imports and imperative strings rescans.

func jsonLargeStructuralProof(b []byte) scalarProof {
	return jsonLargeStructuralProofMasked(b, nil)
}

func jsonLargeStructuralProofMasked(b []byte, m *[4]uint64) scalarProof {
	return jsonLargeStructuralProofCore(b, m, true)
}

func jsonLargeStructuralProofCore(b []byte, m *[4]uint64, schemaPossible bool) scalarProof {
	b = trimScalar(b)
	if len(b) < 32 || len(b) > 16384 {
		return scalarProof{}
	}
	if b[0] != '{' && b[0] != '[' {
		return scalarProof{}
	}
	// 1. Oversized first member key (>= 1024 bytes)
	if b[0] == '{' && len(b) >= 1030 && b[1] == '"' {
		i := 2
		for i < len(b) {
			if b[i] == '\\' {
				i += 2
				continue
			}
			if b[i] == '"' {
				break
			}
			if b[i] < 0x20 {
				i = 0
				break
			}
			i++
		}
		if i >= 1026 && i+1 < len(b) && b[i+1] == ':' {
			return scalarProof{ClassJSONParser, "oversized_key"}
		}
	}

	limit := len(b)
	if limit > 8192 {
		limit = 8192
	}
	if m != nil {
		low1 := (m[1] | ((m[1] & 0x07fffffe) << 32))
		const (
			ofMask   = uint64(1)<<('o'-64) | uint64(1)<<('f'-64)
			anyMask  = ofMask | uint64(1)<<('a'-64) | uint64(1)<<('n'-64) | uint64(1)<<('y'-64)
			oneMask  = ofMask | uint64(1)<<('n'-64) | uint64(1)<<('e'-64)
			allMask  = ofMask | uint64(1)<<('a'-64) | uint64(1)<<('l'-64)
			propMask = uint64(1)<<('p'-64) | uint64(1)<<('r'-64) | uint64(1)<<('o'-64) | uint64(1)<<('e'-64) | uint64(1)<<('t'-64) | uint64(1)<<('i'-64) | uint64(1)<<('s'-64) | uint64(1)<<('y'-64)
			refMask  = uint64(1)<<('r'-64) | uint64(1)<<('e'-64) | uint64(1)<<('f'-64) | uint64(1)<<('d'-64) | uint64(1)<<('s'-64)
		)
		wantSchema := schemaPossible && b[0] == '{' && maskHas(m, '"') &&
			(maskHas(m, '$') && low1&refMask == refMask ||
				len(b) >= 45 && (low1&anyMask == anyMask || low1&oneMask == oneMask || low1&allMask == allMask) ||
				len(b) >= 120 && low1&propMask == propMask)
		if !wantSchema {
			if limit < 45 {
				return scalarProof{}
			}
			opens := 0
			if maskHas(m, '{') {
				rem := b[:limit]
				for len(rem) > 0 && opens < 45 {
					idx := findByte(rem, '{')
					if idx < 0 {
						break
					}
					opens++
					rem = rem[idx+1:]
				}
			}
			if opens < 45 && maskHas(m, '[') {
				rem := b[:limit]
				for len(rem) > 0 && opens < 45 {
					idx := findByte(rem, '[')
					if idx < 0 {
						break
					}
					opens++
					rem = rem[idx+1:]
				}
			}
			if opens < 45 {
				return scalarProof{}
			}
		}
	}

	// 2. Single-pass depth & JSON Schema recursion / combinator bomb check
	inStr := false
	depth, maxDepth := 0, 0
	validTokens := true
	// Every quoted combinator ends in of" (regardless of case).
	// Every reference contains a dollar. A properties-only proof needs
	// at least twelve levels.
	// Collect the necessary cues during the existing structural walk.
	suffixes, dollar := 0, false
	for i := 0; i < limit; i++ {
		c := b[i]
		if c|32 == 'f' && i > 0 && i+1 < limit && b[i-1]|32 == 'o' && b[i+1] == '"' {
			suffixes++
		} else if c == '$' {
			dollar = true
		}
		if inStr {
			if c == '\\' {
				i++
				continue
			}
			if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{', '[':
			depth++
			if depth > maxDepth {
				maxDepth = depth
				if maxDepth >= 45 {
					return scalarProof{ClassJSONParser, "deep_nesting"}
				}
			}
		case '}', ']':
			depth--
			if depth < 0 {
				validTokens = false
			}
		case ':', ',', ' ', '\t', '\r', '\n', '-', '+', '.':
		default:
			if !isASCIIAlphaByte(c) && !jsonDigit(c) {
				validTokens = false
			}
		}
		if !validTokens {
			break
		}
	}
	if b[0] == '{' && validTokens && (suffixes >= 5 || dollar || maxDepth >= 12) &&
		jsonSchemaBomb(b[:limit], maxDepth, suffixes >= 5, dollar) {
		return scalarProof{ClassJSONParser, "schema_bomb"}
	}
	return scalarProof{}
}

func jsonSchemaBomb(b []byte, maxDepth int, combinators, dollar bool) bool {
	if combinators {
		anyOf := countFoldOccurrences(b, `"anyOf"`) + countFoldOccurrences(b, `"oneOf"`) + countFoldOccurrences(b, `"allOf"`)
		if anyOf >= 5 {
			return true
		}
	}
	if maxDepth >= 12 && countFoldOccurrences(b, `"properties"`) >= 6 && countFoldOccurrences(b, `"type"`) >= 6 {
		return true
	}
	// Cyclic or self-referencing $ref inside $defs / definitions
	if dollar {
		refCnt := countFoldOccurrences(b, `"$ref"`)
		if refCnt >= 1 && (containsFoldSlice(b, `"$defs"`) || containsFoldSlice(b, `"definitions"`)) {
			if containsFoldSlice(b, `"#/$defs/`) || containsFoldSlice(b, `"#/definitions/`) {
				return hasSelfOrMutualSchemaRef(b)
			}
			if refCnt >= 2 && (refCnt >= 3 || containsFoldSlice(b, `"$id"`)) && !containsFoldSlice(b, `"#/components/`) {
				return true
			}
		}
	}
	return false
}

func largeEncodedJSONStructuralProof(raw []byte, isURL bool) scalarProof {
	return largeEncodedJSONStructuralProofWithScratch(raw, isURL, nil)
}

func largeEncodedJSONStructuralProofWithScratch(raw []byte, isURL bool, sc *ragel.Scratch) scalarProof {
	return (*fieldProjections)(nil).largeJSONProof(raw, isURL, sc)
}

func (views *fieldProjections) largeJSONProof(raw []byte, isURL bool, sc *ragel.Scratch) scalarProof {
	if len(raw) <= 64 || len(raw) > 24576 {
		return scalarProof{}
	}
	if isURL && sc != nil {
		st := &sc.Stats
		if st.SingleLayerURL && st.BytesTotal == len(raw) && st.NormLen >= 32 && st.NullBytes == 0 &&
			(!maskHas(&st.RawByteMask, '+') || st.QueryPlusDecoded) {
			return jsonLargeStructuralProofMasked(sc.NormBytes(), &st.NormByteMask)
		}
	}
	var buf [16384]byte
	var dec []byte
	var ok bool
	if isURL {
		if !(sliceHasPrefixASCII(raw, "%7b") || sliceHasPrefixASCII(raw, "%5b") || raw[0] == '{' || raw[0] == '[') {
			return scalarProof{}
		}
		dec, ok = singlePercentDecodeUTF8(raw, true, buf[:0])
	} else {
		if raw[0] != '{' && raw[0] != '[' {
			return scalarProof{}
		}
		dec, ok = views.json(raw, buf[:0], false)
	}
	if !ok || len(dec) < 32 {
		return scalarProof{}
	}
	return jsonLargeStructuralProof(dec)
}

func countFoldOccurrences(hay []byte, needle string) int {
	if len(needle) == 0 || len(hay) < len(needle) {
		return 0
	}
	cnt := 0
	limit := len(hay) - len(needle)
	c0 := asciiLowerLUT[needle[0]]
	for i := 0; i <= limit; i++ {
		if asciiLowerLUT[hay[i]] == c0 && eqFoldASCII(hay[i:i+len(needle)], needle) {
			cnt++
			i += len(needle) - 1
		}
	}
	return cnt
}

func hasSelfOrMutualSchemaRef(b []byte) bool {
	// If any #/$defs/<name> or #/definitions/<name> appears inside $defs and
	// either there are >=2 $ref edges among <=4 definitions or a single definition self-references.
	refs := countFoldOccurrences(b, `"#/$defs/`) + countFoldOccurrences(b, `"#/definitions/`)
	return refs >= 2 || (refs == 1 && !containsFoldSlice(b, `"type"`))
}

func jsonMayHaveCtrl(m *[4]uint64) bool {
	const badCtrl0 = (uint64(1)<<32 - 1) &^ (1<<'\t' | 1<<'\n' | 1<<'\r')
	return m[0]&badCtrl0 != 0 || (maskHas(m, '\\') && maskLetter(m, 'u'))
}

func jsonMayHaveCtrlOrNonStdNum(m *[4]uint64) bool {
	if jsonMayHaveCtrl(m) {
		return true
	}
	if maskHas(m, 'N') && maskHas(m, 'a') {
		return true
	}
	if maskHas(m, 'I') && maskHas(m, 'n') && maskHas(m, 'f') && maskHas(m, 'i') && maskHas(m, 't') && maskHas(m, 'y') {
		return true
	}
	const digits0 = uint64(0x3ff) << '0'
	const expHighDigits0 = (uint64(0x7f) << '3') | (1 << '1')
	return m[0]&digits0 != 0 && (maskHas(m, '+') ||
		maskHas(m, '0') && maskLetter(m, 'x') ||
		maskLetter(m, 'e') && m[0]&expHighDigits0 != 0)
}

func jsonMayHaveActionableKey(m *[4]uint64) bool {
	if !maskHas(m, '"') {
		return false
	}
	low1 := m[1] | ((m[1] & 0x07fffffe) << 32)
	const (
		cmMask  = uint64(1)<<('c'-64) | uint64(1)<<('m'-64) | uint64(1)<<('d'-64)
		cmdMask = uint64(1)<<('c'-64) | uint64(1)<<('o'-64) | uint64(1)<<('m'-64) | uint64(1)<<('a'-64) | uint64(1)<<('n'-64) | uint64(1)<<('d'-64)
		exMask  = uint64(1)<<('e'-64) | uint64(1)<<('x'-64) | uint64(1)<<('c'-64)
		admMask = uint64(1)<<('a'-64) | uint64(1)<<('d'-64) | uint64(1)<<('m'-64) | uint64(1)<<('i'-64) | uint64(1)<<('n'-64)
		rolMask = uint64(1)<<('r'-64) | uint64(1)<<('o'-64) | uint64(1)<<('l'-64) | uint64(1)<<('e'-64)
	)
	return low1&cmMask == cmMask || low1&cmdMask == cmdMask || low1&exMask == exMask ||
		low1&admMask == admMask || low1&rolMask == rolMask
}

func jsonParserDifferential(b []byte, allowInner bool) scalarProof {
	return jsonParserDifferentialMasked(b, allowInner, nil)
}

func jsonParserDifferentialMasked(b []byte, allowInner bool, m *[4]uint64) scalarProof {
	_ = allowInner
	b = trimScalar(b)
	if len(b) < 7 || len(b) > 1024 {
		return scalarProof{}
	}
	// UTF-8 BOM prefixed JSON object carrying privileged or command keys
	if operandStarts(b, "\xef\xbb\xbf{") {
		rest := b[3:]
		if (m == nil || jsonMayHaveActionableKey(m)) && hasJSONActionableKey(rest) {
			return scalarProof{ClassJSONParser, "bom_prefixed_json"}
		}
		return scalarProof{}
	}
	if b[0] != '{' {
		return scalarProof{}
	}
	if operandStarts(b, "{\"／／") {
		return scalarProof{ClassJSONParser, "fullwidth_authority_key"}
	}
	// JSON5 single-quoted or bare-key command/SSRF object: {'cmd':'id'} or {cmd:'id'}
	if m == nil || maskHas(m, '\'') {
		if p := json5SingleQuotedProof(b); p.family != "" {
			return p
		}
	}
	if len(b) <= 512 {
		if m == nil || jsonMayHaveCtrlOrNonStdNum(m) {
			if p := jsonControlOrNumberDifferentialMasked(b, m == nil || jsonMayHaveCtrl(m)); p.family != "" {
				return p
			}
		}
		if m == nil || jsonMayHaveActionableKey(m) {
			if p := jsonCommentOrTrailingDifferential(b); p.family != "" {
				return p
			}
		}
	}
	// Mismatched closing delimiter differential: e.g. {"a":[1,2}]}
	if len(b) <= 320 && len(b) >= 10 && b[1] == '"' &&
		(m == nil || maskHas(m, '[') || maskHas(m, ']') || findByte(b, '}') != len(b)-1) &&
		hasMismatchedJSONClose(b) {
		return scalarProof{ClassJSONParser, "mismatched_delimiter"}
	}
	return scalarProof{}
}

func hasJSONActionableKey(b []byte) bool {
	for _, k := range [...]string{`"cmd"`, `"command"`, `"exec"`, `"admin":true`, `"admin": true`, `"is_admin":true`, `"is_admin": true`, `"role":"admin"`, `"role": "admin"`, `"role":"root"`} {
		if containsFoldSlice(b, k) {
			return true
		}
	}
	return false
}

func json5SingleQuotedProof(b []byte) scalarProof {
	if len(b) > 256 || b[len(b)-1] != '}' || findByte(b, '\'') < 0 {
		return scalarProof{}
	}
	p := trimScalar(b[1 : len(b)-1])
	var key []byte
	if len(p) > 2 && p[0] == '\'' {
		end := findByte(p[1:], '\'')
		if end <= 0 {
			return scalarProof{}
		}
		key = p[1 : 1+end]
		p = trimScalar(p[2+end:])
	} else {
		i := 0
		for i < len(p) && sqlNameByte(p[i]) {
			i++
		}
		if i == 0 {
			return scalarProof{}
		}
		key = p[:i]
		p = trimScalar(p[i:])
	}
	if len(p) < 4 || p[0] != ':' {
		return scalarProof{}
	}
	val := trimScalar(p[1:])
	if len(val) < 3 || val[0] != '\'' {
		return scalarProof{}
	}
	end := findByte(val[1:], '\'')
	if end <= 0 {
		return scalarProof{}
	}
	inner := val[1 : 1+end]
	role := argumentMember(key)
	if (role == cmdMember || role == commandMember) && commandMemberValue(inner, true, false) {
		return scalarProof{ClassJSONParser, "json5_single_quoted"}
	}
	if role == accessRoleMember && privilegedMember(role, inner) {
		return scalarProof{ClassJSONParser, "json5_single_quoted"}
	}
	if internalEndpoint(inner, fetchDestination) {
		return scalarProof{ClassJSONParser, "json5_single_quoted"}
	}
	return scalarProof{}
}

func isScopedJSONControlMember(role memberRole) bool {
	switch role {
	case accessRoleMember, adminMember, isAdminMember, actionMember, userMember, userNameMember,
		scopeMember, methodOverrideMember, cmdMember, commandMember:
		return true
	}
	return false
}

func jsonControlOrNumberDifferential(b []byte) scalarProof {
	return jsonControlOrNumberDifferentialMasked(b, true)
}

func jsonControlOrNumberDifferentialMasked(b []byte, checkCtrl bool) scalarProof {
	expectKey := true
	afterColon := false
	var curRole memberRole
	for i := 1; i < len(b); i++ {
		c := b[i]
		switch c {
		case ' ', '\t', '\r', '\n':
			continue
		case '{':
			expectKey, afterColon = true, false
		case '[':
			expectKey, afterColon = false, false
		case ',', '}':
			expectKey, afterColon, curRole = c == ',' || c == '{', false, otherMember
		case ']':
			expectKey, afterColon = false, false
		case ':':
			expectKey, afterColon = false, true
		case '"':
			hasBadCtrl := false
			j := i + 1
			for j < len(b) {
				ch := b[j]
				if checkCtrl && ch < 0x20 && ch != '\t' && ch != '\r' && ch != '\n' {
					hasBadCtrl = true
				}
				if ch == '\\' && j+1 < len(b) {
					if checkCtrl && b[j+1] == 'u' && j+5 < len(b) {
						esc := b[j+2 : j+6]
						if eqFoldASCII(esc, "0000") || eqFoldASCII(esc, "0001") || eqFoldASCII(esc, "2028") || eqFoldASCII(esc, "2029") {
							hasBadCtrl = true
						}
					}
					j += 2
					continue
				}
				if ch == '"' {
					break
				}
				j++
			}
			if j >= len(b) {
				return scalarProof{}
			}
			if expectKey {
				if hasBadCtrl {
					return scalarProof{ClassJSONParser, "control_in_key"}
				}
				if checkCtrl {
					curRole = argumentMember(b[i+1 : j])
				}
				expectKey = false
			} else if afterColon {
				if hasBadCtrl && isScopedJSONControlMember(curRole) {
					return scalarProof{ClassJSONParser, "control_in_privileged_value"}
				}
				afterColon = false
			}
			i = j
		default:
			if afterColon {
				start := i
				for i < len(b) && b[i] != ',' && b[i] != '}' && b[i] != ']' && !trimWSLUT[b[i]] {
					i++
				}
				tok := b[start:i]
				if isNonStandardJSONNumber(tok) {
					return scalarProof{ClassJSONParser, "nonstandard_number"}
				}
				afterColon = false
				i--
			}
		}
	}
	return scalarProof{}
}

func isNonStandardJSONNumber(tok []byte) bool {
	if len(tok) == 0 {
		return false
	}
	if string(tok) == "NaN" || string(tok) == "Infinity" || string(tok) == "-Infinity" || string(tok) == "+Infinity" {
		return true
	}
	if len(tok) >= 3 && tok[0] == '0' && (tok[1] == 'x' || tok[1] == 'X') && isHexSlice(tok[2:]) {
		return true
	}
	if len(tok) >= 2 && tok[0] == '+' && jsonDigit(tok[1]) {
		return true
	}
	// Float overflow exponent >= e309 (e.g. 1e999, 1e309, 1e1000)
	for i := 1; i+1 < len(tok); i++ {
		if (tok[i] == 'e' || tok[i] == 'E') && jsonDigit(tok[0]) {
			exp := tok[i+1:]
			if len(exp) > 0 && (exp[0] == '+' || exp[0] == '-') {
				exp = exp[1:]
			}
			if len(exp) >= 3 && decimalWord(exp) {
				for len(exp) > 1 && exp[0] == '0' {
					exp = exp[1:]
				}
				if string(exp) == "1000" {
					return true
				}
				if len(exp) == 3 {
					val := int(exp[0]-'0')*100 + int(exp[1]-'0')*10 + int(exp[2]-'0')
					if val >= 309 {
						return true
					}
				}
			}
			break
		}
	}
	return false
}

func jsonCommentOrTrailingDifferential(b []byte) scalarProof {
	// First establish a structural discrepancy. Ordinary single-root
	// objects never need the independent key proof.
	inStr := false
	depth := 0
	closedAt := -1
	sawComment, sawTrailingComma := false, false
	var lastNonWS byte
	for i := 0; i < len(b); i++ {
		c := b[i]
		if inStr {
			if c == '\\' {
				i++
				continue
			}
			if c == '"' {
				inStr = false
				lastNonWS = '"'
			}
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			continue
		}
		if c == '/' && i+1 < len(b) {
			if b[i+1] == '/' {
				sawComment = true
				for i < len(b) && b[i] != '\n' {
					i++
				}
				continue
			}
			if b[i+1] == '*' {
				sawComment = true
				i += 2
				for i+1 < len(b) && !(b[i] == '*' && b[i+1] == '/') {
					i++
				}
				i++
				continue
			}
		}
		if closedAt >= 0 {
			// Non-comment tokens after root object closed (trailing garbage or 2nd NDJSON object)
			if hasJSONActionableKey(b) {
				return scalarProof{ClassJSONParser, "trailing_json_differential"}
			}
			return scalarProof{}
		}
		switch c {
		case '"':
			inStr = true
		case '{', '[':
			depth++
		case '}', ']':
			if lastNonWS == ',' {
				sawTrailingComma = true
			}
			depth--
			if depth == 0 {
				closedAt = i
			}
		}
		lastNonWS = c
	}
	if closedAt >= 0 && (sawComment || sawTrailingComma) && hasJSONActionableKey(b) {
		return scalarProof{ClassJSONParser, "json5_comment_or_comma"}
	}
	return scalarProof{}
}

func hasMismatchedJSONClose(b []byte) bool {
	var stack [32]byte
	var state ragel.JSONState
	depth := 0
	for i := 0; i < len(b); {
		c := b[i]
		switch c {
		case ' ', '\t', '\r', '\n':
			i++
		case '{', '[':
			if depth+1 >= len(stack) || !state.Value(c) {
				return false
			}
			stack[depth] = c
			depth++
			i++
		case '}', ']':
			if depth == 0 {
				return c == '}' || c == ']'
			}
			open := stack[depth-1]
			if (c == '}' && open != '{') || (c == ']' && open != '[') {
				return i >= len(b)-3
			}
			if !state.Close(c) {
				return false
			}
			depth--
			i++
		case ',':
			if depth == 0 || !state.Comma(depth, stack[depth-1] == '[') {
				return false
			}
			i++
		case ':':
			if !state.Colon() {
				return false
			}
			i++
		case '"':
			_, end := readJSONStringBytes(b, i)
			if end <= i+1 || b[end-1] != '"' {
				return false
			}
			if state.WantsKey() {
				if !state.Key() {
					return false
				}
			} else if !state.Value('v') {
				return false
			}
			i = end
		default:
			start := i
			for i < len(b) && b[i] != ',' && b[i] != '}' && b[i] != ']' && !trimWSLUT[b[i]] {
				i++
			}
			if i == start || !isValidJSONPrimitiveLiteral(b[start:i]) || !state.Value('v') {
				return false
			}
		}
	}
	return false
}

func hasDuplicateTypedJSONKey(b []byte) bool {
	b = trimScalar(b)
	if len(b) < 10 || b[0] != '{' || b[len(b)-1] != '}' {
		return false
	}
	type kvEntry struct {
		key []byte
		val []byte
	}
	var seen [16]kvEntry
	nSeen := 0
	i := 1
	endObj := len(b) - 1
	for i < endObj {
		for i < endObj && (trimWSLUT[b[i]] || b[i] == ',') {
			i++
		}
		if i >= endObj || b[i] != '"' {
			return false
		}
		key, kEnd := readJSONStringBytes(b, i)
		if kEnd <= i+1 || b[kEnd-1] != '"' {
			return false
		}
		i = kEnd
		for i < endObj && trimWSLUT[b[i]] {
			i++
		}
		if i >= endObj || b[i] != ':' {
			return false
		}
		i++
		for i < endObj && trimWSLUT[b[i]] {
			i++
		}
		if i >= endObj {
			return false
		}
		vStart := i
		if b[i] == '"' {
			_, vEnd := readJSONStringBytes(b, i)
			if vEnd <= i+1 || b[vEnd-1] != '"' {
				return false
			}
			i = vEnd
		} else {
			depth := 0
			for i < endObj {
				c := b[i]
				if c == '"' {
					_, sEnd := readJSONStringBytes(b, i)
					if sEnd <= i+1 {
						return false
					}
					i = sEnd
					continue
				}
				if c == '{' || c == '[' {
					depth++
				} else if c == '}' || c == ']' {
					if depth == 0 {
						break
					}
					depth--
				} else if c == ',' && depth == 0 {
					break
				}
				i++
			}
		}
		val := trimScalar(b[vStart:i])
		for s := 0; s < nSeen; s++ {
			if string(seen[s].key) == string(key) && string(seen[s].val) != string(val) {
				return true
			}
		}
		if nSeen < len(seen) {
			seen[nSeen] = kvEntry{key: key, val: val}
			nSeen++
		}
	}
	return false
}
