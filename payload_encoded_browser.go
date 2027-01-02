package secvec

import (
	"encoding/base64"
)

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
func dataActiveBase64Body(b []byte) ([]byte, bool) {
	if len(b) < 16 || !sliceHasPrefixASCII(b, "data:") {
		return nil, false
	}
	rest := b[5:]
	limit := min(len(rest), 72)
	comma := findByte(rest[:limit], ',')
	if comma < 7 {
		return nil, false
	}
	hdr := rest[:comma]
	if !sliceHasSuffixASCII(hdr, ";base64") {
		return nil, false
	}
	mt := hdr[:len(hdr)-7]
	if semi := findByte(mt, ';'); semi >= 0 {
		mt = mt[:semi]
	}
	if len(mt) == 0 || eqFoldASCII(mt, "text/html") || eqFoldASCII(mt, "image/svg+xml") ||
		eqFoldASCII(mt, "application/xhtml+xml") || eqFoldASCII(mt, "text/xml") ||
		eqFoldASCII(mt, "application/xml") {
		return rest[comma+1:], true
	}
	return nil, false
}

func (views *fieldProjections) encodedBrowserDocument(raw []byte, percent bool) bool {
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
	} else if _, ok := dataActiveBase64Body(b); !ok {
		return false
	}
	if text, ok := dataActiveBase64Body(b); ok {
		if len(text) < 12 || len(text)%4 != 0 || findByte(text, '\n') >= 0 || findByte(text, '\r') >= 0 {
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
		p.kind(i+1) == '(' && int(p.t[i+1].Mate) == z-1 && i+2 < z-1
}
