package secvec

import "github.com/yaklang/minirehs/ragel"

// A prefix admits an optional local grammar. No prefix is a decision.
// The HTTP framer has already accounted for '+' in query and form data.
const maxArgumentBytes = 1024
const maxPathArgumentBytes = 4096

// The raw value retains a form '+' for evidence even though the token
// stream sees a space. Only admit that separator when the framer converted it.
func selectionPrefix(s string, m *httpFieldMeta) bool {
	if len(s) < 10 || len(s) > maxArgumentBytes {
		return false
	}
	for _, op := range [...]string{"query", "mutation", "subscription"} {
		if len(s) <= len(op) || s[:len(op)] != op {
			continue
		}
		rest := s[len(op):]
		switch rest[0] {
		case ' ', '\t':
			return true
		case '+':
			return m.formPlus
		case '\\':
			return m.container == httpJSON && len(rest) >= 2 && (rest[1] == 'n' || rest[1] == 'r' || rest[1] == 't')
		case '%':
			if m.container != httpJSON && len(rest) >= 3 {
				switch rest[1:3] {
				case "20", "09", "0A", "0a", "0D", "0d":
					return true
				}
			}
		}
		return false
	}
	return false
}

func argumentEncoding(loc ParamLocation, m *httpFieldMeta) ragel.FieldEncoding {
	if loc == LocQuery || loc == LocBody && m.container == httpForm || loc == LocCookie && m.argument != 0 || loc == LocPath && m.argument == ragel.SyntaxSQL {
		return ragel.FieldPercent
	}
	if loc == LocBody && m.container == httpJSON {
		return ragel.FieldJSONString
	}
	return ragel.FieldIdentity
}

const argumentWeb = ragel.SyntaxHTML | ragel.SyntaxXML | ragel.SyntaxJavaScript | ragel.SyntaxCSS
const argumentLookup = ragel.SyntaxHTML | ragel.SyntaxJavaScript

func argumentCandidate(loc ParamLocation, m *httpFieldMeta, b []byte) ragel.SyntaxLanguage {
	if len(b) < 3 || len(b) > maxPathArgumentBytes ||
		m.component != httpValueOnly || m.identifier || m.literal || m.filename || m.broken || m.conflict || m.truncated || m.overflow || m.noTrack || m.dotQuote {
		return 0
	}
	isQueryOrCookie := false
	switch loc {
	case LocHeader, LocPath:
		// A header is literal. A path can supply only its own declared
		// percent interpretation. Neither inherits form '+' semantics.
		if m.unfolded || len(b) < 32 || len(b) > maxArgumentBytes || !jsonDigit(b[0]) {
			return 0
		}
		isPath := loc == LocPath
		for _, c := range b[1:min(len(b), 16)] {
			if jsonDigit(c) {
				continue
			}
			if c == ' ' || c == '\t' || c == '\'' || c == '"' || c == ')' || (isPath && c == '%') {
				return ragel.SyntaxSQL
			}
			break
		}
		return 0
	case LocQuery, LocCookie:
		isQueryOrCookie = true
	case LocBody:
		if m.container != httpForm && m.container != httpJSON {
			return 0
		}
	default:
		return 0
	}
	pctField := isQueryOrCookie || m.container == httpForm
	// An encoded first separator is sufficient to choose the grammar.
	// The scanner still validates and consumes the complete field layer.
	c := b[0]
	tail := b[1:]
	if len(b) > maxArgumentBytes {
		// Only a dot segment with its own separator can use the extended
		// token budget. The tail is resolved in the original pass.
		if c != '.' && !(c == '%' && httpHasPrefixFold(b, "%2e")) {
			return 0
		}
	}
	if c == '%' && len(b) >= 24 {
		if m.boundEvent && httpHasSuffixFold(b, "%257d") {
			return ragel.SyntaxJSON
		}
		// Only a complete encoded envelope warrants a typed string check.
		if m.eventCandidate && httpHasPrefixFold(b[len(b)-3:], "%7d") {
			return ragel.SyntaxJSON
		}
		// No general URL decoding assumption is made for cookies.
		if (loc == LocCookie && httpHasPrefixFold(b, "%5b%7b") && httpHasPrefixFold(b[len(b)-6:], "%7d%5d")) ||
			((loc == LocQuery || m.container == httpForm) && httpHasPrefixFold(b, "%22%5b") && httpHasPrefixFold(b[len(b)-6:], "%5d%22")) {
			return ragel.SyntaxJSON
		}
	}
	if c == '%' && pctField {
		h, l := unhex(b[1]), unhex(b[2])
		if h < 0 || l < 0 || len(b) == 3 {
			return 0
		}
		c = byte(h<<4 | l)
		tail = b[3:]
	}
	if len(b) > maxArgumentBytes {
		if c != '.' {
			return 0
		}
		if tail[0] == '.' {
			tail = tail[1:]
		} else if tail[0] == '%' && httpHasPrefixFold(tail, "%2e") {
			tail = tail[3:]
		}
		if tail[0] == '/' || tail[0] == '\\' || (tail[0] == '%' && (httpHasPrefixFold(tail, "%2f") || httpHasPrefixFold(tail, "%5c"))) {
			return ragel.SyntaxTokens
		}
		return 0
	}
	switch c {
	case '[':
		if len(b) >= 12 && len(b) <= 256 && isASCIIAlphaByte(tail[0]) {
			return ragel.SyntaxJavaScript
		}
	case '<':
		if len(b) <= 384 {
			return argumentWeb
		}
	case '/':
		if len(b) <= 384 && (tail[0] == '*' ||
			(pctField && tail[0] == '%' && httpHasPrefixFold(tail, "%2a"))) {
			return argumentWeb
		}
		fallthrough
	case '.', '?', '\\':
		if len(b) >= 8 && (tail[0] == '.' || tail[0] == '?' || tail[0] == '%' || tail[0] == '\\' || tail[0] == '/') {
			return ragel.SyntaxTokens
		}
	case '|', ';', '&', 96:
		return ragel.SyntaxTokens
	case '(':
		if len(b) >= 12 && (tail[0] == ')' || (tail[0] == '%' && httpHasPrefixFold(tail, "%29"))) {
			return ragel.SyntaxTokens
		}
	case '$':
		if tail[0] == '(' || tail[0] == '%' || len(b) >= 12 && (isASCIIAlphaByte(tail[0]) || tail[0] == '{') {
			return ragel.SyntaxTokens
		}
	case ' ', '\t', '\'':
		if len(b) >= 5 {
			return ragel.SyntaxSQL
		}
	case '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		if len(b) >= 6 && (tail[0] == ' ' || tail[0] == '%' || tail[0] == '|') {
			return ragel.SyntaxSQL
		}
		// A numeric operand can end at an application quote or a
		// closing group. Only schedule the longer comparison grammar.
		if len(b) >= 48 {
			for i := 0; i < min(15, len(tail)); i++ {
				if tail[i]-'0' <= 9 {
					continue
				}
				switch tail[i] {
				case '\'', '"', ')', ' ', '%', '\\':
					return ragel.SyntaxSQL
				}
				break
			}
		}
	}
	if len(b) < 5 {
		return 0
	}
	if len(b) >= 20 && len(b) <= 256 && isASCIIAlphaByte(b[0]) && elementAssignment(b) {
		return argumentLookup
	}
	if isASCIIAlphaByte(c) && len(b) <= 128 && sqlEndMarker(b) {
		return ragel.SyntaxSQL
	}
	// A fragment may end at a markup boundary without an opening tag.
	// Gate the script grammar on both ends, including encoded closers.
	if len(b) >= 12 && len(b) <= 256 && isASCIIAlphaByte(c) &&
		(b[len(b)-1] == '>' || (pctField && b[len(b)-3] == '%' && httpHasPrefixFold(b[len(b)-3:], "%3e"))) {
		return ragel.SyntaxJavaScript
	}
	switch c | 32 {
	case 'a':
		if argumentLead(b, "and") || argumentLead(b, "as") {
			return ragel.SyntaxSQL
		}
	case 'b':
		if argumentLead(b, "backup") {
			return ragel.SyntaxSQL
		}
		if argumentLead(b, "bash") {
			return ragel.SyntaxTokens
		}
	case 'i':
		if argumentLead(b, "if") {
			return ragel.SyntaxSQL
		}
	case 'r':
		if argumentLead(b, "restore") {
			return ragel.SyntaxSQL
		}
	case 'd':
		if argumentLead(b, "dir") || argumentLead(b, "dash") || argumentLead(b, "doas") {
			return ragel.SyntaxTokens
		}
	case 'e':
		if argumentLead(b, "exec") || argumentLead(b, "env") {
			return ragel.SyntaxTokens
		}
	case 'l':
		if argumentLead(b, "ls") {
			return ragel.SyntaxTokens
		}
	case 'k', 'z':
		if argumentLead(b, "ksh") || argumentLead(b, "zsh") {
			return ragel.SyntaxTokens
		}
	case 'n':
		if argumentLead(b, "nice") || argumentLead(b, "nohup") {
			return ragel.SyntaxTokens
		}
	case 'o':
		if argumentLead(b, "or") {
			return ragel.SyntaxSQL
		}
	case 'p':
		if argumentLead(b, "passthru") {
			return ragel.SyntaxTokens
		}
	case 's':
		if argumentLead(b, "select") {
			return ragel.SyntaxSQL
		}
		if argumentLead(b, "system") || argumentLead(b, "sh") || argumentLead(b, "sudo") || argumentLead(b, "setsid") {
			return ragel.SyntaxTokens
		}
	case 't':
		if argumentLead(b, "time") {
			return ragel.SyntaxTokens
		}
	case 'w':
		if argumentLead(b, "where") {
			return ragel.SyntaxSQL
		}
	}
	return 0
}

// Only a short identifier immediately followed by an assignment and
// an opening element warrants the cross-language observer.
func elementAssignment(b []byte) bool {
	for i := 1; i <= 10 && i < len(b); i++ {
		c := b[i]
		if isASCIIAlphaByte(c) {
			continue
		}
		switch {
		case c == '=':
			b = b[i+1:]
		case c == '%' && httpHasPrefixFold(b[i:], "%3d"):
			b = b[i+3:]
		default:
			return false
		}
		return len(b) != 0 && (b[0] == '<' || (b[0] == '%' && httpHasPrefixFold(b, "%3c")))
	}
	return false
}

// Require a uniform second percent layer during framing. No mixed
// depth, literal plus, third escape or speculative decoding.
func repeatedObjectEnd(b []byte, sep byte) (end int, plus, candidate bool) {
	valid, assignment := true, false
	for ; end < len(b) && b[end] != sep; end++ {
		c := b[end]
		plus = plus || c == '+'
		if !valid || end >= maxArgumentBytes || c != '%' {
			continue
		}
		if len(b)-end < 5 || b[end+1] != '2' || b[end+2] != '5' {
			valid = false
			continue
		}
		a, z := unhex(b[end+3]), unhex(b[end+4])
		if a < 0 || z < 0 {
			valid = false
			continue
		}
		switch byte(a<<4 | z) {
		case '%', '+', '(', ')', '<', '>', '\\', ';':
			valid = false
		case '=':
			assignment = true
		}
	}
	return end, plus, valid && assignment && !plus && end <= maxArgumentBytes
}

// Locate the wire separator and a possible quoted event assignment in
// the same walk. The hint schedules a grammar, never a decision. Leave
// ambiguous spellings and calls to the normal detector.
func encodedObjectEnd(b []byte, sep byte) (end int, plus, candidate bool) {
	// Finish short values directly. Switch only at a token boundary,
	// after any quote, escape or name already in progress.
scan:
	for stop := min(len(b), 32); ; stop = min(len(b), maxArgumentBytes) {
		// A quote starts a possible name. An opening parenthesis rules
		// out even an earlier assignment. Both escapes start with %2 and
		// end in a decimal digit. Such triples cannot hide a literal '+'
		// or either wire separator ('&', ';'). Never skip malformed input.
		for end < stop && b[end] != sep {
			c := b[end]
			end++
			if c == '%' && len(b)-end >= 2 && b[end] == '2' && b[end+1]-'0' <= 9 {
				c = ' ' + (b[end+1] - '0')
				end += 2
			}
			if c == '(' || c == '+' {
				plus = c == '+'
				candidate = false
				break scan
			}
			if c != '"' || candidate || len(b)-end < 3 || b[end]|32 != 'o' || b[end+1]|32 != 'n' {
				continue
			}
			end += 2
			for end < len(b) && end < maxArgumentBytes && isASCIIAlphaByte(b[end]) {
				end++
			}
			candidate = end < len(b) && (b[end] == '=' || b[end] == '%' && httpHasPrefixFold(b[end:], "%3d"))
		}

		if end >= len(b) || end >= maxArgumentBytes || b[end] == sep {
			break
		}
		end += skipObjectSpan(b[end:], sep)
	}
	// After a veto or a length limit, only framing and '+' remain.
	for end < len(b) && b[end] != sep {
		plus = plus || b[end] == '+'
		end++
	}
	return end, plus, candidate && end <= maxArgumentBytes
}

func sqlEndMarker(b []byte) bool {
	switch b[len(b)-1] | 32 {
	case '-':
		return httpHasSuffixFold(b, "--")
	case '*':
		return httpHasSuffixFold(b, "/*") || httpHasSuffixFold(b, "%2f*")
	case 'a':
		return httpHasSuffixFold(b, "/%2a") || httpHasSuffixFold(b, "%2f%2a")
	case '3':
		return httpHasSuffixFold(b, "%23")
	case '#':
		return true
	}
	return false
}

func argumentLead(b []byte, word string) bool {
	if len(b) <= len(word) {
		return false
	}
	switch b[len(word)] {
	case ' ', '\t', '(', '%', '=', '\\':
		return httpHasPrefixFold(b, word)
	}
	return false
}
