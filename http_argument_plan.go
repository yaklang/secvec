package secvec

import "github.com/yaklang/minirehs/ragel"

// A prefix admits an optional local grammar. No prefix is a decision.
// The HTTP framer has already accounted for '+' in query and form data.
const maxArgumentBytes = 1024
const maxPathArgumentBytes = 4096

func argumentEncoding(loc ParamLocation, m *httpFieldMeta) ragel.FieldEncoding {
	if loc == LocQuery || loc == LocBody && m.container == httpForm || loc == LocCookie && m.argument != 0 {
		return ragel.FieldPercent
	}
	if loc == LocBody && m.container == httpJSON {
		return ragel.FieldJSONString
	}
	return ragel.FieldIdentity
}

const argumentWeb = ragel.SyntaxHTML | ragel.SyntaxXML | ragel.SyntaxJavaScript | ragel.SyntaxCSS

func argumentCandidate(loc ParamLocation, m *httpFieldMeta, b []byte) ragel.SyntaxLanguage {
	if len(b) < 3 || len(b) > maxPathArgumentBytes || (loc != LocQuery && loc != LocCookie && !(loc == LocBody && (m.container == httpForm || m.container == httpJSON))) ||
		m.component != httpValueOnly || m.identifier || m.literal || m.filename || m.broken || m.conflict || m.truncated || m.overflow || m.noTrack || m.dotQuote {
		return 0
	}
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
		// Only a complete encoded envelope warrants a typed string check.
		if m.eventCandidate && httpHasPrefixFold(b[len(b)-3:], "%7d") {
			return ragel.SyntaxJSON
		}
		// No general URL decoding assumption is made for cookies.
		if loc == LocCookie && httpHasPrefixFold(b, "%5b%7b") && httpHasPrefixFold(b[len(b)-6:], "%7d%5d") ||
			(loc == LocQuery || m.container == httpForm) && httpHasPrefixFold(b, "%22%5b") && httpHasPrefixFold(b[len(b)-6:], "%5d%22") {
			return ragel.SyntaxJSON
		}
	}
	if c == '%' && (loc == LocQuery || loc == LocCookie || m.container == httpForm) {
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
		} else if httpHasPrefixFold(tail, "%2e") {
			tail = tail[3:]
		}
		if tail[0] == '/' || tail[0] == '\\' || httpHasPrefixFold(tail, "%2f") || httpHasPrefixFold(tail, "%5c") {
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
			(loc == LocQuery || loc == LocCookie || m.container == httpForm) && httpHasPrefixFold(tail, "%2a")) {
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
		if len(b) >= 12 && (tail[0] == ')' || httpHasPrefixFold(tail, "%29")) {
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
	}
	if len(b) < 5 {
		return 0
	}
	if isASCIIAlphaByte(c) && len(b) <= 128 && sqlEndMarker(b) {
		return ragel.SyntaxSQL
	}
	// A fragment may end at a markup boundary without an opening tag.
	// Gate the script grammar on both ends, including encoded closers.
	if len(b) >= 12 && len(b) <= 256 && isASCIIAlphaByte(c) &&
		(b[len(b)-1] == '>' || (loc == LocQuery || loc == LocCookie || m.container == httpForm) && httpHasPrefixFold(b[len(b)-3:], "%3e")) {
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

// Locate the wire separator and a possible quoted event assignment in
// the same walk. The hint schedules a grammar, never a decision. Leave
// ambiguous spellings and calls to the normal detector.
func encodedObjectEnd(b []byte, sep byte) (end int, plus, candidate bool) {
	var name, call bool
	for end < len(b) && b[end] != sep {
		c := b[end]
		if c == '+' {
			plus = true
		}
		if !call && end < maxArgumentBytes {
			switch {
			case c == '(' || c == '%' && httpHasPrefixFold(b[end:], "%28"):
				call = true
			case name && !isASCIIAlphaByte(c):
				candidate = c == '=' || c == '%' && httpHasPrefixFold(b[end:], "%3d")
				name = false
			case !candidate && !name && c|32 == 'o' && end+1 < len(b) && b[end+1]|32 == 'n':
				name = end > 0 && b[end-1] == '"' || end >= 3 && string(b[end-3:end]) == "%22"
			}
		}
		end++
	}
	return end, plus, candidate && !call && !plus && end <= maxArgumentBytes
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
