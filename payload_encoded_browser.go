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
	name, rest := takeBrowserName(b[1:])
	rest = browserSpace(rest)
	switch {
	case eqFoldASCII(name, "script"):
		const close = "</script>"
		if len(rest) <= len(close)+1 || rest[0] != '>' || !sliceHasSuffixASCII(rest, close) {
			return false
		}
		return browserActionCall(rest[1 : len(rest)-len(close)])
	case eqFoldASCII(name, "svg"), eqFoldASCII(name, "img"), eqFoldASCII(name, "body"):
		if len(rest) > 0 && rest[0] == '/' {
			rest = browserSpace(rest[1:])
		}
		attr, tail := takeBrowserName(rest)
		tail = browserSpace(tail)
		if !eqFoldASCII(attr, "onload") && !eqFoldASCII(attr, "onerror") || len(tail) < 5 || tail[0] != '=' {
			return false
		}
		value := trimScalar(tail[1 : len(tail)-1])
		if len(value) > 0 && value[len(value)-1] == '/' {
			value = trimScalar(value[:len(value)-1])
		}
		if len(value) >= 2 && (value[0] == '\'' || value[0] == '"') && value[0] == value[len(value)-1] {
			value = value[1 : len(value)-1]
		}
		return browserActionCall(value)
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
