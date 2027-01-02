package secvec

import "github.com/yaklang/minirehs/ragel"

var browserInputNameClassifier = func() *ragel.ASCIIClassifier {
	c, err := ragel.CompileASCIIClassifier([]string{
		`(?i:(?:user|untrusted|unsanitized|unescaped)_?(?:input|html|markup|content))`,
	}, 256)
	if err != nil {
		panic(err)
	}
	return c
}()

// The only alias carried across a statement is a simple declaration
// read by the very next assignment. No block, write, call or intervening
// statement may change the binding. JS identifiers are case-sensitive.
func (p *browserCode) markupBinding(sink, end int) bool {
	if sink < 8 || end != sink+3 || p.kind(sink+2) != jsIdent || p.kind(sink-2) != jsIdent ||
		p.kind(sink-3) != ';' || p.kind(1) != jsIdent || p.kind(2) != '=' ||
		!(p.word(0, "const") || p.word(0, "let") || p.word(0, "var")) ||
		string(p.text(1)) != string(p.text(sink+2)) || p.end(3) != sink-3 {
		return false
	}
	return p.composed(3, sink-3, true)
}

// The wildcard and executable URL must belong to the same call.
// Only inspect a top-level URL-valued property of the message object.
func (p *browserCode) scriptMessage(start, end int) bool {
	if p.kind(start) != '{' || int(p.t[start].Mate) != end-1 {
		return false
	}
	for i := start + 1; i < end-1; {
		if (p.kind(i) != jsIdent && p.kind(i) != jsString) || p.kind(i+1) != ':' {
			return false
		}
		z := p.end(i + 2)
		if z == i+3 && p.kind(i+2) == jsString && (eqFoldASCII(p.text(i), "url") || eqFoldASCII(p.text(i), "href") || eqFoldASCII(p.text(i), "src")) {
			v := trimScalar(p.text(i + 2))
			if sliceHasPrefixASCII(v, "javascript:") && findByte(v, '(') >= 0 && v[len(v)-1] == ')' {
				return true
			}
		}
		i = z + 1
	}
	return false
}

// A script scheme alone can be a link placeholder. Require a qualified
// bridge invocation or an actual navigation, with a complete operand.
func (p *browserCode) scriptScheme() bool {
	if !p.word(0, "javascript") || p.kind(1) != ':' {
		return false
	}
	n := p.n
	if p.kind(n-1) == ';' {
		n--
	}
	i := 2
	if p.word(i, "window") && p.kind(i+1) == '.' {
		i += 2
	}
	if p.word(i, "location") {
		if p.property(i, "location", "href") {
			i += 2
		}
		return n == i+3 && p.kind(i+1) == '=' && p.kind(i+2) == jsString && browserAuthority(p.text(i+2))
	}
	if p.kind(i) != jsIdent || p.kind(i+1) != '.' || p.kind(i+2) != jsIdent || p.kind(i+3) != '(' || int(p.t[i+3].Mate) != n-1 {
		return false
	}
	return hasSuffixFoldASCII(p.text(i), "bridge") || p.word(i, "android") || p.word(i, "external")
}

// A raw HTML attribute alone cannot distinguish business data from
// user input. Require a browser source or a directly bound input
// explicitly marked as user-controlled. No property, call or qualified
// reference inherits a name-based role.
func rawHTMLReference(v []byte) bool {
	p := browserCode{b: v}
	if !p.lex() {
		return false
	}
	if p.n == 1 && p.kind(0) == jsIdent {
		return inputName(p.text(0))
	}
	return p.input(0, p.n, -1)
}

func inputName(b []byte) bool {
	return browserInputNameClassifier.Classify(b) != 0
}

func rawHTMLTag(b []byte) bool {
	if len(b) < 12 || b[0] != '<' {
		return false
	}
	tag, body := takeBrowserName(b[1:])
	if len(tag) == 0 {
		return false
	}
	if len(body) > 0 && body[0] == '>' {
		body = browserSpace(body[1:])
		if !operandStarts(body, "{@html") || len(body) <= 6 || !trimWSLUT[body[6]] {
			return false
		}
		v, tail, ok := takeOperand(body[7:], '}')
		tail = browserSpace(tail)
		return ok && rawHTMLReference(v) && len(tail) == len(tag)+3 && operandStarts(tail, "</") &&
			string(tail[2:len(tail)-1]) == string(tag) && tail[len(tail)-1] == '>'
	}
	if len(body) == 0 || !trimWSLUT[body[0]] {
		return false
	}
	consumeBrowserTok := func(tok string) bool {
		body = browserSpace(body)
		if !hasPrefixFoldASCII(body, tok) {
			return false
		}
		body = body[len(tok):]
		return true
	}
	if !consumeBrowserTok("dangerouslySetInnerHTML") || !consumeBrowserTok("=") ||
		!consumeBrowserTok("{") || !consumeBrowserTok("{") ||
		!consumeBrowserTok("__html") || !consumeBrowserTok(":") {
		return false
	}
	v, tail, ok := takeOperand(body, '}')
	tail = browserSpace(tail)
	return ok && rawHTMLReference(v) && len(tail) > 0 && tail[0] == '}' && string(browserSpace(tail[1:])) == "/>"
}

func declaredRawHTML(b []byte) bool {
	start, after, ok := takeOperand(b, '=')
	if !ok {
		return false
	}
	kw, rest := takeBrowserName(start)
	if !eqFoldASCII(kw, "const") && !eqFoldASCII(kw, "let") && !eqFoldASCII(kw, "var") {
		return false
	}
	identifier, rest := takeBrowserName(browserSpace(rest))
	return len(identifier) > 0 && len(browserSpace(rest)) == 0 && rawHTMLTag(trimScalar(withoutTerminator(after)))
}

// A const query object followed by one const extraction can carry a
// source into the next expression. No intervening statement or block,
// no fall-through to arbitrary object getters or sanitized copies.
func (p *browserCode) boundQueryValue(a, z int) bool {
	if a < 16 || !p.word(0, "const") || p.kind(1) != jsIdent || p.kind(2) != '=' || !p.word(3, "new") || !p.word(4, "URLSearchParams") || p.kind(5) != '(' {
		return false
	}
	loc := 6
	if p.word(loc, "window") && p.kind(loc+1) == '.' {
		loc += 2
	}
	if !p.property(loc, "location", "search") || int(p.t[5].Mate) != loc+3 {
		return false
	}
	i := loc + 4
	if p.kind(i) != ';' || !p.word(i+1, "const") || p.kind(i+2) != jsIdent || p.kind(i+3) != '=' || p.kind(i+4) != jsIdent ||
		string(p.text(i+4)) != string(p.text(1)) || p.kind(i+5) != '.' || !p.word(i+6, "get") ||
		p.kind(i+7) != '(' || p.kind(i+8) != jsString || p.kind(i+9) != ')' || p.kind(i+10) != ';' || a < i+11 {
		return false
	}
	for j := i + 11; j < a; j++ {
		switch p.kind(j) {
		case ';', '{', '}':
			return false
		}
	}
	for j := a; j < z; j++ {
		if p.kind(j) == jsIdent && string(p.text(j)) == string(p.text(i+2)) &&
			(j == a || p.kind(j-1) == '+') && (j+1 == z || p.kind(j+1) == '+') {
			return true
		}
	}
	return false
}
