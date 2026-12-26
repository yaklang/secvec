package secvec

import "encoding/base64"

// In a form, a literal plus is a space. Only a percent-escaped plus can
// start a charset shift there. Decode after field framing and require a
// canonical shift of the markup delimiters, never a literal embed URL.
func shiftedBrowserDocument(raw []byte, form bool) bool {
	if len(raw) < 14 || len(raw) > 3*maxNumericView {
		return false
	}
	if form {
		if !sliceHasPrefixASCII(raw, "%2b") {
			return false
		}
	} else if !operandStarts(raw, "+A") {
		return false
	}
	b := raw
	var buf [3 * maxNumericView]byte
	if form {
		var ok bool
		b, ok = singlePercentDecodeUTF8(raw, true, buf[:0])
		if !ok {
			return false
		}
	}
	if len(b) > maxNumericView || !operandStarts(b, "+A") || b[len(b)-1] != '-' ||
		findByte(b, '<') >= 0 || findByte(b, '>') >= 0 {
		return false
	}
	var docBuf [maxNumericView]byte
	doc, changed, issue := decodeUTF7BoundedInto(b, maxNumericView, true, docBuf[:0])
	if !changed || issue != 0 || findByte(doc, '+') >= 0 || findByte(doc, 0) >= 0 {
		return false
	}
	if inlineBrowserAction(doc) {
		return true
	}
	t, tail, ok := readBrowserTag(doc)
	if !ok || t.selfClosing || t.openValue || t.pendingTag || t.policy != nil || !eqFoldASCII(t.name, "iframe") ||
		!eqFoldASCII(trimScalar(tail), "</iframe>") {
		return false
	}
	path, ok := networkReference(t.dest)
	return ok && len(path) > 1 && path[0] == '/'
}

func hasShiftedUTF7Lead(raw []byte, form bool) bool {
	i := 0
	for i < len(raw) {
		c := raw[i]
		if trimWSLUT[c] || form && c == '+' && !(i+1 < len(raw) && raw[i+1] == 'A') && !(i+3 < len(raw) && raw[i+1] == '%' && raw[i+2] == '4' && raw[i+3] == '1') {
			// In form mode, '+' is whitespace unless it starts "+A" (kept literal since queryPlus=false in shiftedSQLDocument).
			if c == '+' {
				break
			}
			i++
			continue
		}
		if c == '%' && i+2 < len(raw) && raw[i+1] == '0' && (raw[i+2] == '9' || (raw[i+2]|32) == 'a' || (raw[i+2]|32) == 'd' || raw[i+2] == 'c' || raw[i+2] == 'b') {
			i += 3
			continue
		}
		if c == '%' && i+2 < len(raw) && raw[i+1] == '2' && raw[i+2] == '0' {
			i += 3
			continue
		}
		break
	}
	if i >= len(raw) {
		return false
	}
	rem := raw[i:]
	if rem[0] == '+' {
		return len(rem) >= 2 && (rem[1] == 'A' || rem[1] == '%')
	}
	return form && sliceHasPrefixASCII(rem, "%2b")
}

// shiftedSQLDocument decodes RFC 2152 UTF-7 shifted-base64 tokens (+ACc-,
// +ADs-, +ADw-, etc.) into a fixed stack buffer with zero heap allocations
// and requires a complete SQL interruption or predicate grammar witness.
func shiftedSQLDocument(raw []byte, form bool) bool {
	return (*fieldProjections)(nil).shiftedSQLDocument(raw, form)
}
func (views *fieldProjections) shiftedSQLDocument(raw []byte, form bool) bool {
	if len(raw) < 12 || len(raw) > 3*maxNumericView || !hasShiftedUTF7Lead(raw, form) {
		return false
	}
	b := raw
	var buf [3 * maxNumericView]byte
	if form && findByte(raw, '%') >= 0 {
		// Decode %XX first without collapsing '+' so +ADw- / +ACc- UTF-7 shifts remain intact.
		var ok bool
		b, ok = views.text(raw, nil, nil, false, buf[:0])
		if !ok {
			return false
		}
	}
	b = trimScalar(b)
	if len(b) < 12 || len(b) > maxNumericView || !operandStarts(b, "+A") {
		return false
	}
	var out [maxNumericView]byte
	n, shifts := 0, 0
	for i := 0; i < len(b); {
		if b[i] == '+' && i+4 < len(b) && b[i+1] == 'A' && b[i+2] >= 'C' && b[i+2] <= 'H' {
			j := i + 1
			for j < len(b) && j-(i+1) <= 64 && isUTF7Base64Byte(b[j]) {
				j++
			}
			if j > i+1 && j-(i+1) <= 64 && j < len(b) && b[j] == '-' {
				var raw16 [64]byte
				dn, err := strictUTF7Encoding.Decode(raw16[:], b[i+1:j])
				if err == nil && dn >= 2 && dn%2 == 0 {
					asciiOK := true
					for k := 0; k < dn; k += 2 {
						if raw16[k] != 0 || raw16[k+1] < 0x20 || raw16[k+1] >= 0x7f {
							asciiOK = false
							break
						}
					}
					if asciiOK && n+dn/2 <= len(out) {
						for k := 0; k < dn; k += 2 {
							out[n] = raw16[k+1]
							n++
						}
						shifts++
						i = j + 1
						continue
					}
				}
			}
		}
		if n >= len(out) {
			return false
		}
		if b[i] == '+' {
			out[n] = ' '
		} else {
			out[n] = b[i]
		}
		n++
		i++
	}
	if shifts == 0 {
		return false
	}
	doc := trimScalar(out[:n])
	// Strip an XML/HTML charset declaration prologue (e.g. <?charset=UTF-8) before a quote interruption.
	if operandStarts(doc, "<?") {
		if q := findByte(doc, '\''); q > 2 && q <= 32 {
			doc = doc[q:]
		} else if q := findByte(doc, '"'); q > 2 && q <= 32 {
			doc = doc[q:]
		}
	}
	if len(doc) < 4 {
		return false
	}
	if (doc[0] == '\'' || doc[0] == '"') && len(doc) < len(out) {
		// Prepend a synthetic 1-byte identifier prefix in-place only if doc starts with a bare quote
		// followed by '; <DML>' or 'OR/AND <predicate>' so interruptedValue / interruptedSQL sees <prefix>'...
		if len(doc)+1 <= len(out) {
			copy(out[1:1+len(doc)], doc)
			out[0] = 'x'
			prefixed := out[:1+len(doc)]
			if transportedSQL(prefixed, true) {
				return true
			}
		}
	}
	return transportedSQL(doc, true)
}

// A compatibility spelling of the tag plus a second spelling of the
// call punctuation can describe an attempted action. This is a separate
// positive signal, not HTML entity decoding of ordinary script text.
func foldedEntityCall(b []byte) bool {
	const close = "</script>"
	if len(b) > maxNumericView || !sliceHasPrefixASCII(b, "<script") || !sliceHasSuffixASCII(b, close) {
		return false
	}
	t, tail, ok := readBrowserTag(b)
	if !ok || !t.inlineScript() || t.pendingTag || t.openValue || len(tail) <= len(close) {
		return false
	}
	body := tail[:len(tail)-len(close)]
	if findByte(body, '&') < 0 {
		return false
	}
	var buf [maxNumericView]byte
	n, pairs := 0, 0
	for len(body) > 0 {
		c, size := body[0], 1
		if c == '&' {
			switch {
			case operandStarts(body, "&lpar;"):
				c, size = '(', 6
			case operandStarts(body, "&rpar;"):
				c, size = ')', 6
			case operandStarts(body, "&#"):
				r, k, ok := parseGhostNumericEntity(body)
				if !ok || r != '(' && r != ')' {
					return false
				}
				c, size = byte(r), k
			default:
				return false
			}
			if c == '(' {
				pairs |= 1
			} else {
				pairs |= 2
			}
		}
		buf[n] = c
		n++
		body = body[size:]
	}
	return pairs == 3 && browserActionCall(buf[:n])
}

// Browser data documents need the original letter case. Only unroll
// complete transport encodings, and never URL-decode a sibling header,
// arbitrary JSON string or a fragment of a larger field.
func encodedBrowserDocument(raw []byte, percent bool) bool {
	return (*fieldProjections)(nil).encodedBrowserDocument(raw, percent)
}
func (views *fieldProjections) encodedBrowserDocument(raw []byte, percent bool) bool {
	const prefix = "data:text/html;base64,"
	if len(raw) < 10 || len(raw) > maxProofBytes {
		return false
	}
	b := raw
	if percent && (sliceHasPrefixASCII(raw, "data") || raw[0] == '<' || raw[0] == '\'' || raw[0] == '"' ||
		(raw[0] == '%' && len(raw) >= 3 && (raw[1] == '2' || raw[1] == '3' || raw[1] == '4' || raw[1] == '6' || raw[1] == '0'))) {
		var buf [maxProofBytes]byte
		for i := 0; i < 4; i++ {
			layer := views
			if i != 0 {
				layer = nil
			}
			dec, mask, ok := layer.container(b, false, buf[:])
			if !ok || len(dec) >= len(b) || mask[0]&1 != 0 {
				return false
			}
			b = dec
			if mask[0]&(1<<'%') == 0 {
				break
			}
		}
	} else if !sliceHasPrefixASCII(b, prefix) {
		return false
	}
	if sliceHasPrefixASCII(b, prefix) {
		text := b[len(prefix):]
		if len(text) < 16 || len(text)%4 != 0 || findByte(text, '\n') >= 0 || findByte(text, '\r') >= 0 {
			return false
		}
		var decoded [768]byte
		if base64.StdEncoding.DecodedLen(len(text)) > len(decoded) {
			return false
		}
		n, err := base64.StdEncoding.Strict().Decode(decoded[:], text)
		if err != nil {
			return false
		}
		b = decoded[:n]
	}
	if inlineBrowserAction(b) {
		return true
	}
	var view [maxNumericView]byte
	if n := foldScalarSyntax(b, &view, false); n > 0 {
		return inlineBrowserAction(view[:n])
	}
	return false
}

// A closed active element or an event attribute in its own start tag.
// A script keyword, inert script type and encoded plain HTML all fail.
func inlineBrowserAction(b []byte) bool {
	b = trimScalar(b)
	if len(b) > 2 && (b[0] == '"' || b[0] == '\'') && b[1] == '>' {
		b = browserSpace(b[2:])
	}
	if len(b) < 10 || b[0] != '<' || b[len(b)-1] != '>' {
		return false
	}
	t, tail, ok := readBrowserTag(b)
	if !ok || t.pendingTag || t.openValue || t.disabled || t.ambiguousEvent {
		return false
	}
	tail = trimScalar(tail)
	if eqFoldASCII(t.name, "script") {
		const close = "</script>"
		return t.inlineScript() &&
			sliceHasSuffixASCII(tail, close) && browserActionCall(tail[:len(tail)-len(close)])
	}
	if len(tail) > 0 && (t.selfClosing || len(tail) != len(t.name)+3 || tail[0] != '<' || tail[1] != '/' ||
		!eqFoldASCII(tail[2:len(tail)-1], string(t.name))) {
		return false
	}
	if t.actionableEvent() {
		return true
	}
	// Classify attempted active URI and legacy CSS syntax. These facts
	// do not imply the client supports the feature or ran the code.
	if eqFoldASCII(t.name, "iframe") || eqFoldASCII(t.name, "img") || eqFoldASCII(t.name, "a") ||
		eqFoldASCII(t.name, "form") || eqFoldASCII(t.name, "button") {
		u := trimScalar(t.dest)
		if sliceHasPrefixASCII(u, "javascript:") && browserActionCall(u[11:]) {
			return true
		}
	}
	if len(t.style) > 0 {
		prop, expr := takeBrowserNameBeforeColon(t.style)
		expr = trimScalar(withoutTerminator(trimScalar(expr)))
		name, rest := takeBrowserName(prop)
		return len(name) > 0 && isASCIIAlphaByte(name[0]) && len(rest) == 0 && sliceHasPrefixASCII(expr, "expression(") &&
			expr[len(expr)-1] == ')' && browserActionCall(expr[11:len(expr)-1])
	}
	return false
}

func focusControl(tag []byte) bool {
	return eqFoldASCII(tag, "input") || eqFoldASCII(tag, "textarea") || eqFoldASCII(tag, "button") || eqFoldASCII(tag, "select")
}

func tagEvent(tag, attr []byte) bool {
	switch {
	case eqFoldASCII(attr, "onload"), eqFoldASCII(attr, "onerror"):
		return eqFoldASCII(tag, "svg") || eqFoldASCII(tag, "body") || eqFoldASCII(tag, "img") ||
			eqFoldASCII(tag, "iframe") || eqFoldASCII(tag, "audio") || eqFoldASCII(tag, "video") || eqFoldASCII(tag, "source")
	case eqFoldASCII(attr, "onfocus"):
		return focusControl(tag)
	case eqFoldASCII(attr, "ontoggle"):
		return eqFoldASCII(tag, "details")
	}
	return false
}

func browserActionCall(b []byte) bool {
	p := browserCode{b: b}
	if !p.lex() {
		return false
	}
	i := 0
	if p.word(0, "window") && p.kind(1) == '.' {
		i += 2
	}
	z := p.n
	if p.kind(z-1) == ';' {
		z--
	}
	return (p.word(i, "alert") || p.word(i, "confirm") || p.word(i, "prompt") || p.word(i, "eval") || p.word(i, "msgbox") || p.word(i, "execute")) &&
		p.kind(i+1) == '(' && int(p.t[i+1].match) == z-1 && i+2 < z-1
}
