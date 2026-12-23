package secvec

import "encoding/base64"

// Browser data documents need the original letter case. Only unroll
// complete transport encodings, and never URL-decode a sibling header,
// arbitrary JSON string or a fragment of a larger field.
func encodedBrowserDocument(raw []byte, percent bool) bool {
	const prefix = "data:text/html;base64,"
	if len(raw) < 10 || len(raw) > maxProofBytes {
		return false
	}
	b := raw
	if percent && (raw[0] == '%' || sliceHasPrefixASCII(raw, "data") || raw[0] == '<' || raw[0] == '\'' || raw[0] == '"') {
		var buf [maxProofBytes]byte
		for i := 0; i < 4; i++ {
			n, mask, ok := decodePercentIntoMasked(b, buf[:])
			if !ok || n >= len(b) || mask[0]&1 != 0 {
				return false
			}
			b = buf[:n]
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
		return !t.selfClosing && t.dest == nil && (t.kind == nil || eqFoldASCII(t.kind, "module") ||
			eqFoldASCII(t.kind, "text/javascript") || eqFoldASCII(t.kind, "application/javascript")) &&
			sliceHasSuffixASCII(tail, close) && browserActionCall(tail[:len(tail)-len(close)])
	}
	if len(tail) > 0 && (t.selfClosing || len(tail) != len(t.name)+3 || tail[0] != '<' || tail[1] != '/' ||
		!eqFoldASCII(tail[2:len(tail)-1], string(t.name))) {
		return false
	}
	if t.event != nil && (!focusControl(t.name) || t.autofocus) && browserActionCall(t.event) {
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
