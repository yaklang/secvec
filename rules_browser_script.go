package secvec

// Compact snippets only. Retain byte ranges and matched delimiters so
// a sink can inspect its own argument, not every source in the field.
// Quotes are opaque tokens. A comment is a boundary, not string glue.
type browserToken struct {
	from, to    uint16
	kind, match byte
}

const (
	jsIdent byte = iota + 1
	jsNumber
	jsString
	jsAppend
	jsArrow
	jsCompare
)

type browserCode struct {
	b                []byte
	t                [96]browserToken
	n                int
	call, assignment bool
	requireSource    bool
}

func (p *browserCode) lex() bool {
	l := browserLexer{b: p.b, t: p.t[:]}
	ok := l.scan(false)
	p.n, p.call, p.assignment = l.n, l.call, l.assignment
	return ok
}

// The ordinary expression and a component share strings, comments,
// delimiters and operator roles. A component can also contain tag ends.
type browserLexer struct {
	b                []byte
	t                []browserToken
	n                int
	call, assignment bool
}

func (p *browserLexer) scan(component bool) bool {
	var stack [16]byte
	depth := 0
	b := p.b
	t := p.t
	tCap := len(t)
	n := 0
	call, assignment := false, false
	for i := 0; i < len(b); {
		a, c := i, b[i]
		i++
		switch {
		case trimWSLUT[c]:
			continue
		case c == '/' && i < len(b) && b[i] == '*':
			i++
			for i+1 < len(b) && (b[i] != '*' || b[i+1] != '/') {
				i++
			}
			if i+1 >= len(b) {
				p.n, p.call, p.assignment = n, call, assignment
				return false
			}
			i += 2
			continue
		case c == '/' && i < len(b) && b[i] == '/':
			end := findByte(b[i+1:], '\n')
			if end < 0 {
				p.n, p.call, p.assignment = n, call, assignment
				return depth == 0 && n > 0
			}
			i += end + 2
			continue
		}
		if n == tCap {
			p.n, p.call, p.assignment = n, call, assignment
			return false
		}
		m := byte(0)
		switch {
		case c == '\'' || c == '"' || c == 0x60:
			for i < len(b) && b[i] != c {
				if b[i] == '\\' {
					i++
				} else if (b[i] == '\n' || b[i] == '\r') && c != 0x60 {
					p.n, p.call, p.assignment = n, call, assignment
					return false
				}
				i++
			}
			if i >= len(b) {
				p.n, p.call, p.assignment = n, call, assignment
				return false
			}
			i++
			c = jsString
		case isASCIIAlphaByte(c) || c == '_' || c == '$':
			for i < len(b) && (sqlNameByte(b[i]) || b[i] == '$') {
				i++
			}
			c = jsIdent
		case jsonDigit(c):
			for i < len(b) && jsonDigit(b[i]) {
				i++
			}
			c = jsNumber
		case c == '(' || c == '[' || c == '{':
			if depth == len(stack) {
				p.n, p.call, p.assignment = n, call, assignment
				return false
			}
			stack[depth] = byte(n)
			depth++
		case c == ')' || c == ']' || c == '}':
			if depth == 0 {
				p.n, p.call, p.assignment = n, call, assignment
				return false
			}
			depth--
			m = stack[depth]
			d := t[m].kind
			if c == ')' && d != '(' || c == ']' && d != '[' || c == '}' && d != '{' {
				p.n, p.call, p.assignment = n, call, assignment
				return false
			}
			t[m].match = byte(n)
		case c == '+' && i < len(b) && b[i] == '=':
			c = jsAppend
			i++
		case c == '=' && i < len(b) && b[i] == '>':
			c = jsArrow
			i++
		case (c == '=' || c == '!') && i < len(b) && b[i] == '=':
			c = jsCompare
			i++
			if i < len(b) && b[i] == '=' {
				i++
			}
		case component && c == '/' && (a > 0 && b[a-1] == '<' || i < len(b) && b[i] == '>'):
			// Closing and self-closing tags, never a regular expression.
		case c < 33 || c > 126 || c == '\\' || c == '/':
			p.n, p.call, p.assignment = n, call, assignment
			return false
		}
		if c == '(' {
			call = true
		} else if c == '=' || c == jsAppend {
			assignment = true
		}
		t[n] = browserToken{uint16(a), uint16(i), c, m}
		n++
	}
	p.n, p.call, p.assignment = n, call, assignment
	return depth == 0 && n > 0
}

func (p *browserCode) kind(i int) byte {
	if i < 0 || i >= p.n {
		return 0
	}
	return p.t[i].kind
}

func (p *browserCode) text(i int) []byte {
	if i < 0 || i >= p.n {
		return nil
	}
	t := p.t[i]
	if t.kind == jsString {
		return p.b[t.from+1 : t.to-1]
	}
	return p.b[t.from:t.to]
}

func (p *browserCode) word(i int, w string) bool {
	return p.kind(i) == jsIdent && eqFoldASCII(p.text(i), w)
}

func (p *browserCode) property(i int, obj, name string) bool {
	return p.word(i, obj) && p.kind(i+1) == '.' && p.word(i+2, name)
}

// Locate a single expression in its enclosing argument or statement.
// Nested calls are part of the value, not independent arguments.
func (p *browserCode) end(i int) int {
	for ; i < p.n; i++ {
		switch p.kind(i) {
		case ';', ',', ')', '}', ']':
			return i
		case '(', '{', '[':
			i = int(p.t[i].match)
		}
	}
	return i
}

// Bind the callback's formal parameter before accepting a .data access.
// In particular, a local object named "data" is not a message source.
func (p *browserCode) messageParameter() (param, from, to int) {
	i := 0
	if p.word(0, "window") && p.kind(1) == '.' {
		i = 2
	}
	switch {
	case p.word(i, "onmessage") && p.kind(i+1) == '=':
		i += 2
	case p.word(i, "addEventListener") && p.kind(i+1) == '(' && p.kind(i+2) == jsString && eqFoldASCII(p.text(i+2), "message") && p.kind(i+3) == ',':
		i += 4
	default:
		return -1, 0, 0
	}
	fn := p.word(i, "function")
	if fn {
		i++
	}
	if p.kind(i) == '(' && p.kind(i+1) == jsIdent && p.kind(i+2) == ')' {
		param = i + 1
		i += 3
	} else if !fn && p.kind(i) == jsIdent {
		param = i
		i++
	} else {
		return -1, 0, 0
	}
	if !fn {
		if p.kind(i) != jsArrow {
			return -1, 0, 0
		}
		i++
	}
	if p.kind(i) == '{' {
		return param, i + 1, int(p.t[i].match)
	}
	if fn {
		return -1, 0, 0
	}
	return param, i, p.end(i)
}

func (p *browserCode) input(a, z, param int) bool {
	for i := a; i < z; i++ {
		if p.kind(i) != jsIdent {
			continue
		}
		if p.word(i, "sanitize") || p.word(i, "encodeURI") || p.word(i, "encodeURIComponent") || p.word(i, "escape") || p.word(i, "createHTML") {
			return false
		}
		if i+2 >= z || p.kind(i+1) != '.' {
			continue
		}
		if param >= 0 && p.word(i+2, "data") && string(p.text(param)) == string(p.text(i)) {
			return true
		}
		if p.kind(i-1) == '.' && !p.word(i-2, "window") && !p.word(i-2, "document") {
			continue
		}
		if p.word(i, "location") && (p.word(i+2, "hash") || p.word(i+2, "search") || p.word(i+2, "href")) ||
			p.word(i, "document") && (p.word(i+2, "cookie") || p.word(i+2, "referrer") || p.word(i+2, "URL") || p.word(i+2, "body") && i+4 < z && p.kind(i+3) == '.' && p.word(i+4, "innerText")) ||
			p.word(i, "window") && p.word(i+2, "name") ||
			(p.word(i, "localStorage") || p.word(i, "sessionStorage")) && p.word(i+2, "getItem") && p.kind(i+3) == '(' ||
			(p.word(i, "searchParams") || p.word(i, "URLSearchParams")) && p.word(i+2, "get") && p.kind(i+3) == '(' {
			return true
		}
	}
	return p.requireSource && p.boundQueryValue(a, z)
}

// Join dynamic HTML templates only within the same expression. An
// ordinary string, identifier or read of a DOM property is insufficient.
func (p *browserCode) composed(a, z int, markup bool) bool {
	if p.requireSource || a >= z {
		return false
	}
	var literal, dynamic, join bool
	for i := a; i < z; i++ {
		switch p.kind(i) {
		case jsString:
			t := p.text(i)
			if len(t) > 0 && (!markup || findByte(t, '<') >= 0) {
				literal = true
			}
		case jsIdent:
			if p.kind(i+1) == '(' {
				return false
			}
			dynamic = true
		case '+':
			join = true
		}
	}
	return literal && dynamic && join
}

func (p *browserCode) flow() string {
	param, a, z := p.messageParameter()
	if param < 0 {
		a, z = 0, p.n
	}
	for i := a; i < z; i++ {
		if p.kind(i) != jsIdent {
			continue
		}
		if p.computedCall(i, z, param) {
			return "browser_computed_call"
		}
		// A receiver is required for a DOM destination. Do not promote
		// textContent, a dictionary key, a comparison, or a property read.
		if (p.kind(i+1) == '=' || p.kind(i+1) == jsAppend) && i+2 < z {
			j := p.end(i + 2)
			if p.kind(i-1) == '.' && (p.word(i, "innerHTML") || p.word(i, "outerHTML") || p.word(i, "srcdoc")) &&
				(p.input(i+2, j, param) || p.namedHTMLInput(i+2, j) || p.composed(i+2, j, true) || p.markupBinding(i, j) || p.literalActiveHTML(i+2, j)) {
				return "browser_html_assignment"
			}
			if (p.word(i, "location") || p.property(i-2, "location", "href")) && p.input(i+2, j, param) {
				return "browser_navigation"
			}
		}
		if p.kind(i+1) != '(' {
			continue
		}
		start, stop := i+2, int(p.t[i+1].match)
		if start >= stop || stop > z {
			continue
		}
		end := p.end(start)
		switch {
		case p.literalInvocation(i, start, end):
			return "browser_literal_code"
		case p.selectorInsertion(i, z, param):
			return "browser_html_insertion"
		case p.word(i, "html") && p.kind(i-1) == '.' && p.kind(i-2) == ')' && end == stop:
			open := int(p.t[i-2].match)
			if (p.word(open-1, "$") || p.word(open-1, "jQuery")) && p.kind(open-2) != '.' && p.input(start, end, param) {
				return "browser_html_insertion"
			}
		case p.kind(i-1) == '.' && p.word(i, "insertAdjacentHTML") && end < stop:
			if p.input(end+1, stop, param) || p.composed(end+1, stop, true) {
				return "browser_html_insertion"
			}
		case p.property(i-2, "document", "write") || p.property(i-2, "document", "writeln"):
			if p.input(start, end, param) || p.namedHTMLInput(start, end) || p.composed(start, end, true) {
				return "browser_document_write"
			}
		case p.property(i-2, "location", "assign") || p.property(i-2, "location", "replace"):
			if p.input(start, end, param) {
				return "browser_navigation"
			}
		case p.word(i, "eval") || p.word(i, "settimeout") || p.word(i, "setinterval") || p.word(i, "Function") && p.word(i-1, "new"):
			if p.input(start, end, param) || p.locationParameter(start, end) || p.composed(start, end, false) {
				return "browser_dynamic_code"
			}
		case p.word(i, "postMessage") && end+2 == stop && p.kind(end+1) == jsString && string(p.text(end+1)) == "*":
			if p.input(start, end, param) || p.scriptMessage(start, end) {
				return "browser_wildcard_message"
			}
		}
	}
	return ""
}

type browserKwSlot struct {
	w0, w1, w2 uint64
	length     uint8
}

const browserKwTabMask = 127

var (
	browserKwLenMask [256]uint32
	browserKwHashTab [browserKwTabMask + 1]browserKwSlot
)

func init() {
	words := [...]string{
		"callback", "jsonp", "constructor",
		"const", "let", "var",
		"javascript",
		"spawn", "spawnsync", "execfile", "execfilesync", "subprocess", "os", "child_process",
		"contextbridge", "window", "ipcmain", "chrome", "browser",
		"self", "globalthis",
		"innerhtml", "outerhtml", "srcdoc", "location",
		"settimeout", "setinterval", "eval", "open",
		"appendto", "prependto", "insertbefore", "insertafter", "html", "insertadjacenthtml",
		"document", "function", "postmessage",
		"dompurify", "caches", "localstorage", "sessionstorage", "fetch",
	}
	for _, w := range words {
		n := len(w)
		c0 := toLowerASCII(w[0])
		bit := uint32(1) << uint(n)
		browserKwLenMask[c0] |= bit
		if c0 >= 'a' && c0 <= 'z' {
			browserKwLenMask[c0-'a'+'A'] |= bit
		}
		w0, w1, w2, h := packFoldedKey24(w)
		slot := (h ^ (h >> 16)) & browserKwTabMask
		for browserKwHashTab[slot].length != 0 {
			slot = (slot + 1) & browserKwTabMask
		}
		browserKwHashTab[slot] = browserKwSlot{w0: w0, w1: w1, w2: w2, length: uint8(n)}
	}
}

func isBrowserExprKeyword(b []byte) bool {
	n := len(b)
	if n < 2 || n > 24 || browserKwLenMask[b[0]]&(uint32(1)<<uint(n)) == 0 {
		return false
	}
	var w0, w1, w2 uint64
	h := uint32(2166136261)
	for i := 0; i < n; i++ {
		c := asciiLowerLUT[b[i]]
		h = (h ^ uint32(c)) * 16777619
		switch {
		case i < 8:
			w0 |= uint64(c) << (uint(i) * 8)
		case i < 16:
			w1 |= uint64(c) << (uint(i-8) * 8)
		default:
			w2 |= uint64(c) << (uint(i-16) * 8)
		}
	}
	slot := (h ^ (h >> 16)) & browserKwTabMask
	nl := uint8(n)
	for {
		e := &browserKwHashTab[slot]
		if e.length == 0 {
			return false
		}
		if e.length == nl && e.w0 == w0 && e.w1 == w1 && e.w2 == w2 {
			return true
		}
		slot = (slot + 1) & browserKwTabMask
	}
}

func mayFallbackRawBrowserGadget(b []byte) bool {
	switch b[0] | 32 {
	case 'c':
		return len(b) > 6 && eqFoldASCII(b[:5], "const") && trimWSLUT[b[5]]
	case 'l':
		return len(b) > 4 && eqFoldASCII(b[:3], "let") && trimWSLUT[b[3]]
	case 'v':
		return len(b) > 4 && eqFoldASCII(b[:3], "var") && trimWSLUT[b[3]]
	case 'w':
		return len(b) > 14 && eqFoldASCII(b[:11], "window.name")
	}
	return false
}

// browserExprPreGate rejects non-JS scalars (User-Agents, MIME headers, URLs,
// base64, form pairs, and parenthesized prose) in two lightweight register
// stages before zeroing the 576-byte browserCode token array.
func browserExprPreGate(b []byte, callback, template bool) bool {
	if template {
		return len(b) >= 28 && (b[0]|32) == 'c' && eqFoldASCII(b[:11], "constructor")
	}
	canRawFallback := !callback && mayFallbackRawBrowserGadget(b)
	hasParenOrEq := false
	hasDotQuoteTag := false
	n := len(b)
	// Stage 1: pure structural & lexical legality check (zero identifier hashing).
	for i := 0; i < n; {
		c := b[i]
		i++
		if c >= '0' && c <= 'z' {
			if c == '=' {
				hasParenOrEq = true
			} else if c == '<' {
				hasDotQuoteTag = true
			} else if c == 0x60 {
				hasDotQuoteTag = true
				for i < n && b[i] != 0x60 {
					if b[i] == '\\' {
						i++
					}
					i++
				}
				if i >= n {
					return canRawFallback
				}
				i++
			} else if c == '\\' && !canRawFallback {
				return false
			}
			continue
		}
		switch c {
		case ' ', '\t', '\n', '\r', '\v', '\f':
		case '(':
			hasParenOrEq = true
		case '.':
			hasDotQuoteTag = true
		case '\'', '"':
			hasDotQuoteTag = true
			for i < n && b[i] != c {
				if b[i] == '\\' {
					i++
				} else if b[i] == '\n' || b[i] == '\r' {
					return canRawFallback
				}
				i++
			}
			if i >= n {
				return canRawFallback
			}
			i++
		case '/':
			if i < n && b[i] == '*' {
				i++
				for i+1 < n && (b[i] != '*' || b[i+1] != '/') {
					i++
				}
				if i+1 >= n {
					return canRawFallback
				}
				i += 2
			} else if i < n && b[i] == '/' {
				end := findByte(b[i+1:], '\n')
				if end < 0 {
					i = n
				} else {
					i += end + 2
				}
			} else if !canRawFallback {
				return false
			}
		default:
			if (c < 33 || c > 126) && !canRawFallback {
				return false
			}
		}
	}
	if callback {
		return hasDotQuoteTag || hasParenOrEq
	}
	if !hasParenOrEq || !hasDotQuoteTag {
		return false
	}
	// Stage 2: require at least one closed-set browser/process sink or source keyword.
	for i := 0; i < n; {
		c := b[i]
		if isASCIIAlphaByte(c) || c == '_' || c == '$' {
			start := i
			i++
			for i < n && (sqlNameByte(b[i]) || b[i] == '$') {
				i++
			}
			if isBrowserExprKeyword(b[start:i]) {
				return true
			}
			continue
		}
		i++
	}
	return false
}

func browserExpression(b []byte) string {
	if len(b) > 768 || len(b) < 9 {
		return ""
	}
	callback := b[0] == '?'
	if callback {
		k, v, ok := takeOperand(b[1:], '=')
		if !ok || !eqFoldASCII(k, "callback") && !eqFoldASCII(k, "jsonp") {
			return ""
		}
		b = v
	}
	template := operandStarts(b, "{{") && sliceHasSuffixASCII(b, "}}")
	if template {
		b = trimScalar(b[2 : len(b)-2])
	}
	if len(b) == 0 || !isASCIIAlphaByte(b[0]) && b[0] != '$' && b[0] != '_' && b[0] != '(' {
		return ""
	}
	if !browserExprPreGate(b, callback, template) {
		return ""
	}
	return evalBrowserExpression(b, callback, template)
}

func evalBrowserExpression(b []byte, callback, template bool) string {
	p := browserCode{b: b}
	if !p.lex() {
		if declaredRawHTML(b) {
			return "framework_raw_html"
		}
		if windowNameScriptGadget(b) {
			return "browser_script_gadget"
		}
		return ""
	}
	if b[0] == '(' && !p.groupedCall() {
		return ""
	}
	if !callback && !p.call && !p.assignment {
		return ""
	}
	if template {
		if p.dynamicConstructor() {
			return "template_dynamic_code"
		}
		return ""
	}
	if p.scriptScheme() {
		return "script_destination"
	}
	if callback {
		if p.word(0, "__proto__") && p.n == 3 && p.kind(1) == '.' && p.kind(2) == jsIdent ||
			p.property(0, "constructor", "prototype") && p.n == 5 && p.kind(3) == '.' && p.kind(4) == jsIdent {
			return "callback_property"
		}
		if p.property(0, "object", "prototype") || p.property(0, "window", "name") && p.n == 3 {
			return "callback_property"
		}
		if p.input(0, p.n, -1) && (p.call || p.kind(1) == '.' && p.kind(3) == '=') {
			return "callback_expression"
		}
		if p.kind(1) == ';' && p.kind(2) == jsIdent && p.kind(3) == '(' {
			return "callback_statement"
		}
	}
	if !callback && p.call && p.processLaunch() {
		return "process_invocation"
	}
	if !callback {
		if effect := p.runtimeEffect(); effect != "" {
			return effect
		}
	}
	if x := p.flow(); x != "" {
		return x
	}
	if p.ignoredSanitizer() {
		return "browser_original_html"
	}
	if p.framePolicy() {
		return "scripted_frame"
	}
	if p.storedResponse() {
		return "browser_cache_response"
	}
	if p.routeOverride() {
		return "browser_route_override"
	}
	if effect := p.storageEffect(); effect != "" {
		return effect
	}
	return p.callbackSink()
}

func (p *browserCode) dynamicConstructor() bool {
	return p.property(0, "constructor", "constructor") && p.kind(3) == '(' && p.kind(4) == jsString && p.kind(5) == ')' && p.callEndsAt(6, p.n)
}

func (p *browserCode) literalActiveHTML(a, z int) bool {
	if z != a+1 || p.kind(a) != jsString {
		return false
	}
	s := trimScalar(p.text(a))
	if len(s) < 8 || s[0] != '<' || s[len(s)-1] != '>' {
		return false
	}
	if inlineBrowserAction(s) {
		return true
	}
	t, _, ok := readBrowserTag(s)
	if !ok || t.pendingTag || t.openValue {
		return false
	}
	return (eqFoldASCII(t.name, "iframe") || eqFoldASCII(t.name, "script") ||
		eqFoldASCII(t.name, "object") || eqFoldASCII(t.name, "embed")) && len(t.dest) > 0
}

func windowNameScriptGadget(b []byte) bool {
	semi := findByte(b, ';')
	if semi < 14 || semi+16 >= len(b) {
		return false
	}
	assign := trimScalar(b[:semi])
	if !sliceHasPrefixASCII(assign, "window.name") {
		return false
	}
	rhs := trimScalar(assign[len("window.name"):])
	if len(rhs) < 4 || rhs[0] != '=' {
		return false
	}
	rhs = trimScalar(rhs[1:])
	if len(rhs) < 3 || (rhs[0] != '\'' && rhs[0] != '"') || rhs[len(rhs)-1] != rhs[0] {
		return false
	}
	markup := trimScalar(b[semi+1:])
	t, tail, ok := readBrowserTag(markup)
	if !ok || !eqFoldASCII(t.name, "script") || t.selfClosing || len(t.dest) == 0 || !eqFoldASCII(trimScalar(tail), "</script>") {
		return false
	}
	_, q, hasQ := takeOperand(t.dest, '?')
	if !hasQ {
		return false
	}
	for len(q) > 0 {
		pair, rest, _ := takeOperand(q, '&')
		k, v, hasEq := takeOperand(pair, '=')
		if hasEq && (eqFoldASCII(k, "callback") || eqFoldASCII(k, "jsonp") || eqFoldASCII(k, "cb")) && eqFoldASCII(v, "window.name") {
			return true
		}
		q = rest
	}
	return false
}
