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
	if len(b) < 32 || len(b) > 16384 || b[0] != '{' && b[0] != '[' {
		return scalarProof{}
	}
	return (*quoteIndex)(nil).scan(b, true, true, schemaPossible, m)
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

func jsonParserDifferentialMasked(b []byte, _ bool, m *[4]uint64) scalarProof {
	return jsonParserDifferentialIndexed(b, m, nil)
}

// quotes, when present, must be the local index built on this exact
// trimmed field, never a parent, decoded sibling or different view.
func jsonParserDifferentialIndexed(b []byte, m *[4]uint64, quotes *quoteIndex) scalarProof {
	return jsonFieldDifferential(b, m, nil, quotes)
}

// A non-nil observation is conclusive even when no delimiter was found.
// Keep all flags, ordering and length checks in this one dispatch.
func jsonFieldDifferential(raw []byte, m *[4]uint64, known *jsonFieldObservation, quotes *quoteIndex) scalarProof {
	b := trimScalar(raw)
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
	if len(b) > 512 {
		return scalarProof{}
	}
	checkScalars := m == nil || jsonMayHaveCtrlOrNonStdNum(m)
	checkLayout := m == nil || jsonMayHaveActionableKey(m)
	checkClose := len(b) >= 10 && len(b) <= 320 && b[1] == '"'
	if !checkScalars && !checkLayout {
		if !checkClose {
			return scalarProof{}
		}
		// With no array delimiters the only possible mismatch is an
		// extra close. Look for a first brace only when this can avoid
		// opening a cursor. A shared observation or index is cheaper.
		if known == nil && (quotes == nil || !quotes.ready) && !maskHas(m, '[') && !maskHas(m, ']') && findByte(b, '}') == len(b)-1 {
			return scalarProof{}
		}
	}
	end := cap(raw) - cap(b) + len(b)
	if known == nil {
		if len(raw) != len(b) || quotes != nil && !quotes.ready {
			quotes = nil
		}
		local := jsonFieldRequest{mask: m, close: checkClose, scalars: checkScalars, layout: checkLayout, quotes: quotes}.read(b)
		known = &local
		end = len(b)
	}
	if checkScalars {
		if p := known.scalar; p.family != "" {
			return p
		}
	}
	if checkLayout {
		if p := known.layoutProof(b); p.family != "" {
			return p
		}
	}
	if checkClose && jsonMismatchedClose(*known, end) {
		return scalarProof{ClassJSONParser, "mismatched_delimiter"}
	}
	return scalarProof{}
}

var jsonActionableTerms = func() *ragel.LiteralMask {
	keys := []string{`"cmd"`, `"command"`, `"exec"`, `"admin":true`, `"admin": true`, `"is_admin":true`, `"is_admin": true`, `"role":"admin"`, `"role": "admin"`, `"role":"root"`}
	decl := make([]ragel.LiteralBit, len(keys))
	for i, k := range keys {
		decl[i] = ragel.LiteralBit{Text: k}
	}
	p, err := ragel.CompileLiteralMask(decl)
	if err != nil {
		panic(err)
	}
	return p
}()

func hasJSONActionableKey(b []byte) bool {
	return jsonActionableTerms.ContainsAny(b)
}

func json5SingleQuotedProof(b []byte) scalarProof {
	if len(b) > 256 || b[len(b)-1] != '}' {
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

func isNonStandardJSONNumber(tok []byte) bool {
	return jsonNumberDifferential(ragel.InspectJSONNumberForm(tok))
}

// The original exponent window applies only to digit-leading atoms.
// The exponent sign and fractional scale do not alter this check.
func jsonNumberDifferential(v ragel.JSONNumberForm) bool {
	return v.NonFinite || v.Hexadecimal || v.PlusDigit ||
		!v.Negative && !v.ExponentOverflow && v.Exponent >= 309 && v.Exponent <= 1000
}
