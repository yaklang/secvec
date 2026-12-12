package secvec

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Preserve the original dissection limit outside the screening API.
// A screen only grows the fixed-size stack on the first excess level.
const (
	inlineJSONDepth = 32
	screenJSONDepth = 128
)

// Validate tokens as they are extracted. Parent containers are tracked
// by the leaf scanner, so no parse tree or second validation pass is needed.
type jsonGrammar struct {
	state         byte
	bad           bool
	layoutEscapes uint16
	letterEscapes int
}

// Zero means the first value. Other states identify the last token,
// with distinct states for commas in an object and in an array.
func (g *jsonGrammar) value(next byte) {
	switch g.state {
	case 0, '[', ':', 'a':
	default:
		g.bad = true
	}
	g.state = next
}

func (g *jsonGrammar) key() {
	if g.state != '{' && g.state != 'o' {
		g.bad = true
	}
	g.state = 'k'
}

func (g *jsonGrammar) colon() {
	if g.state != 'k' {
		g.bad = true
	}
	g.state = ':'
}

func (g *jsonGrammar) comma(depth int, array bool) {
	if depth == 0 || g.state != 'v' {
		g.bad = true
	}
	g.state = 'o'
	if array {
		g.state = 'a'
	}
}

func (g *jsonGrammar) close(c byte) {
	if g.state != 'v' && !(c == '}' && g.state == '{') && !(c == ']' && g.state == '[') {
		g.bad = true
	}
	g.state = 'v'
}

// readString keeps the original escaped bytes for the inline decoder.
// A bad escape is reported without discarding later, independent fields.
// Consume a prefix of a JSON network report's URL during string framing.
// Stop *before* any nontrivial JSON byte so the caller can validate the
// rest normally. An encoded vertical bar can be a list separator inside
// a query value. The authority, path and parameter names never qualify.
// This is provisional until the whole report and all tracks are checked.
func reportURLPrefix(b []byte, start int) (int, bool) {
	if len(b)-start < 8 || string(b[start:start+8]) != "https://" {
		return start, false
	}
	var query, value, separator bool
	key := 0
	i := start + 8
	// Restrict this interpretation to absolute DNS URLs with a literal
	// path boundary. User information and numeric or encoded authorities
	// have different semantics.
	dot, letter := false, false
	for ; i < len(b) && b[i] != '/'; i++ {
		c := b[i]
		switch {
		case isASCIIAlphaByte(c):
			letter = true
		case c == '.' && i > start+8 && b[i-1] != '.':
			dot, letter = true, false
		case c == '-' || jsonDigit(c):
		default:
			return i, false
		}
	}
	if !dot || !letter {
		return i, false
	}
	for ; i < len(b); i++ {
		c := b[i]
		switch {
		case c == '"':
			return i, separator
		case c <= ' ' || c >= 0x7f || c == '\\' || c == '#' || c == '|':
			return i, false
		case c == '?' && !query:
			query, key = true, i+1
		case c == '&' && query:
			value, key = false, i+1
		case c == '=' && query && !value:
			if i == key {
				return i, false
			}
			value = true
		case c == '%':
			if !value || i+2 >= len(b) || !isHexChar(b[i+1]) || !isHexChar(b[i+2]) {
				return i, false
			}
			if b[i+1] == '7' && (b[i+2] == 'C' || b[i+2] == 'c') {
				separator = true
			}
			i += 2
		}
	}
	return i, false
}

// Track a conservative subset of serialized CSP directives. Only a list
// containing a connect-src directive can corroborate a network report.
// Stop at the first unexpected byte so JSON validation resumes there.
// This is a lexical check, not a general CSP parser.
func policyListPrefix(b []byte, start int) (int, bool) {
	var connect, sources, token bool
	for i := start; i < len(b); i++ {
		c := b[i]
		switch {
		case c == '"':
			return i, connect && (token || start == i)
		case c == ';':
			if !token {
				return i, false
			}
			start, sources, token = i+1, false, false
		case c == ' ':
			if start == i {
				start++
			} else if !sources {
				if string(b[start:i]) == "connect-src" {
					if connect {
						return i, false
					}
					connect = true
				}
				sources = true
			}
		case c >= 'a' && c <= 'z' || c == '-' || jsonDigit(c):
			token = sources
		case !sources:
			return i, false
		case c >= 'A' && c <= 'Z':
			token = true
		default:
			switch c {
			case '\'', '*', '.', '/', ':', '_', '?', '&', '=', '+':
				token = true
			default:
				return i, false
			}
		}
	}
	return len(b), false
}

func (g *jsonGrammar) readString(b []byte, i int, entry *httpFieldMeta, policy bool) ([]byte, int) {
	start := i + 1
	g.letterEscapes = 0
	g.layoutEscapes = 0
	i = start
	if entry != nil && policy {
		i, entry.policyList = policyListPrefix(b, start)
	} else if entry != nil {
		i, entry.querySeparator = reportURLPrefix(b, start)
	}
	for i < len(b) {
		c := b[i]
		switch {
		case c == '"':
			return b[start:i], i + 1
		case c == '\\':
			i++
			if i == len(b) {
				break
			}
			switch b[i] {
			case 'n', 'r', 't':
				// Count actual JSON layout escapes, not a literal
				// backslash followed by a letter. Undercounting after
				// saturation cannot explain all backslashes.
				if g.layoutEscapes < 65535 {
					g.layoutEscapes++
				}
				fallthrough
			case '"', '\\', '/', 'b', 'f':
				g.letterEscapes = -1
				i++
			case 'u':
				i++
				var value rune
				for j := 0; j < 4; j++ {
					if i == len(b) {
						g.bad = true
						break
					}
					d := unhex(b[i])
					if d < 0 {
						g.bad = true
						break
					}
					value = value<<4 | rune(d)
					i++
				}
				// A single-byte low projection of a Unicode letter can
				// look like invalid UTF-8. Never mark ASCII escapes,
				// surrogate halves or low bytes that introduce syntax.
				if g.letterEscapes >= 0 && byte(value) >= 0x80 && unicode.IsLetter(value) {
					g.letterEscapes++
				} else {
					g.letterEscapes = -1
				}
			default:
				g.bad = true
				i++
			}
		case c >= utf8.RuneSelf:
			_, n := utf8.DecodeRune(b[i:])
			if n == 1 {
				g.bad = true
			}
			i += n
		default:
			if c < ' ' {
				g.bad = true
			}
			i++
		}
	}
	g.bad = true
	return b[start:], len(b)
}

func jsonDigit(c byte) bool { return '0' <= c && c <= '9' }

// readScalar consumes exactly one number or literal. A misplaced digit
// or trailing token is diagnosed by the next grammar transition.
func (g *jsonGrammar) readScalar(b []byte, i int) int {
	g.value('v')
	if b[i] == 't' || b[i] == 'f' || b[i] == 'n' {
		word := "true"
		switch b[i] {
		case 'f':
			word = "false"
		case 'n':
			word = "null"
		}
		if len(b)-i >= len(word) && string(b[i:i+len(word)]) == word {
			return i + len(word)
		}
		g.bad = true
		return jsonFragmentEnd(b, i)
	}
	if b[i] == '-' {
		i++
	}
	if i == len(b) || !jsonDigit(b[i]) {
		g.bad = true
		return i
	}
	if b[i] == '0' {
		i++
	} else {
		for i < len(b) && jsonDigit(b[i]) {
			i++
		}
	}
	if i < len(b) && b[i] == '.' {
		i++
		if i == len(b) || !jsonDigit(b[i]) {
			g.bad = true
		}
		for i < len(b) && jsonDigit(b[i]) {
			i++
		}
	}
	if i < len(b) && (b[i] == 'e' || b[i] == 'E') {
		i++
		if i < len(b) && (b[i] == '+' || b[i] == '-') {
			i++
		}
		if i == len(b) || !jsonDigit(b[i]) {
			g.bad = true
		}
		for i < len(b) && jsonDigit(b[i]) {
			i++
		}
	}
	return i
}

// For an undeclared body a leading '[' is also common in log prefixes,
// INI sections and Markdown. Only route plausible containers into JSON.
// Opaque fields still receive full payload inspection.
func looksLikeJSONContainer(b []byte) bool {
	if len(b) == 0 || (b[0] != '{' && b[0] != '[') {
		return false
	}
	i := 1
	for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\n' || b[i] == '\r') {
		i++
	}
	if i == len(b) || b[i] == '"' {
		return true
	}
	if b[0] == '{' {
		return b[i] == '}'
	}
	switch b[i] {
	case '{', '[', ']', '-':
		return true
	case 't', 'f', 'n':
		return httpHasPrefixFold(b[i:], "true") || httpHasPrefixFold(b[i:], "false") || httpHasPrefixFold(b[i:], "null")
	default:
		return jsonDigit(b[i])
	}
}

type jsonFormat uint8

const (
	jsonSingle jsonFormat = iota
	jsonLines
	jsonInText
)

func jsonMedia(media string) (bool, jsonFormat) {
	media, _, _ = strings.Cut(media, ";")
	media = strings.TrimSpace(media)
	switch media {
	case "application/x-ndjson", "application/ndjson", "application/x-json-stream":
		return true, jsonLines
	case "application/json", "text/json", "application/csp-report":
		return true, jsonSingle
	}
	return strings.HasSuffix(media, "+json"), jsonSingle
}

func jsonFragmentEnd(b []byte, start int) int {
	for i := start + 1; i < len(b); i++ {
		switch b[i] {
		case '"', '[', ']', '{', '}', ',':
			return i
		}
	}
	return len(b)
}

// A schema declaration is local to an object and its children. A declaration in a
// sibling, an unrelated URL, and repeated keys cannot neutralize a
// class name. Keep both the raw name and value in the candidate set.
const (
	jsonTypeKey uint8 = 1 << iota
	jsonContextKey
	jsonKeyRepeated
)

func (s *jsonScope) metadataKey(k []byte) {
	var mask uint8
	switch string(k) {
	case "@type":
		mask = jsonTypeKey
	case "@context":
		mask = jsonContextKey
	default:
		return
	}
	if s.linkedKeys&mask != 0 {
		s.linkedKeys |= jsonKeyRepeated
	}
	s.linkedKeys |= mask
}

// Recognize only the root of a dotted HTTP(S) origin in an explicit
// @context string. This is syntax evidence for the type name only. Never
// fetch or trust the remote vocabulary. The URL is scanned independently.
func simpleJSONContext(v []byte) bool {
	if len(v) < 10 || len(v) > 262 {
		return false
	}
	switch {
	case string(v[:8]) == "https://":
		v = v[8:]
	case string(v[:7]) == "http://":
		v = v[7:]
	default:
		return false
	}
	if v[len(v)-1] == '/' {
		v = v[:len(v)-1]
	}
	if len(v) > 253 {
		return false
	}
	part, dots := 0, 0
	letters := true
	for i, c := range v {
		if c == '.' {
			if part == 0 || v[i-1] == '-' {
				return false
			}
			part = 0
			dots++
			letters = true
			continue
		}
		if !isASCIIAlphaByte(c) {
			if !jsonDigit(c) && (c != '-' || part == 0) {
				return false
			}
			letters = false
		}
		part++
		if part > 63 {
			return false
		}
	}
	return dots > 0 && letters && part >= 2
}

func (s *jsonScope) metadataValue(b *httpParamBatch, k, v []byte) {
	switch string(k) {
	case "@context":
		s.schema = simpleJSONContext(v)
	case "@type":
		n := len(b.slots)
		if n > 0 && b.slots[n-1].name == "@type" && b.views.fields[n-1].component == httpNameOnly && b.views.fields[n-1].scope == s.offset+1 {
			s.typeSlot = n
		}
	}
}

// Unresolved names propagate up to the nearest explicit context, never
// sideways to another object. Each field index enters and leaves this
// stack once. Arrays, later declarations and nested overrides are local
// to this document. Unknown contexts are boundaries as well.
func (s *jsonScope) finishMetadata(b *httpParamBatch, root bool) {
	if s.linkedKeys&jsonKeyRepeated == 0 && s.typeSlot > 0 {
		i := s.typeSlot - 1
		if b.localTypeLabel(i, &b.views.fields[i]) {
			b.jsonTypes = append(b.jsonTypes, i)
		}
	}
	if s.linkedKeys&jsonContextKey == 0 && !root {
		return
	}
	if s.schema && s.linkedKeys&jsonKeyRepeated == 0 {
		for _, i := range b.jsonTypes[s.typeStart:] {
			b.views.fields[i].identifier = true
			b.regions.inlineName = true
		}
	}
	b.jsonTypes = b.jsonTypes[:s.typeStart]
}

// A synthetic type-key lane contains only the key, never its value.
// Require the adjacent scalar in this exact object. Class paths, URLs,
// escape sequences, bracketed types and encoded names cannot qualify.
func (b *httpParamBatch) localTypeLabel(index int, m *httpFieldMeta) bool {
	if index+1 >= len(b.views.fields) {
		return false
	}
	next := &b.views.fields[index+1]
	field := b.slots[index+1]
	if next.container != httpJSON || next.component != httpValueOnly || next.scope != m.scope || next.parent != m.parent ||
		next.depth != m.depth || next.conflict || next.truncated || next.broken || field.name != "@type" {
		return false
	}
	name := field.value
	if len(name) < 2 || len(name) > 63 || !isASCIIAlphaByte(name[0]) {
		return false
	}
	for i := 1; i < len(name); i++ {
		if b := name[i]; !isASCIIAlphaByte(b) && !jsonDigit(b) && b != '_' && b != '-' {
			return false
		}
	}
	return name != "true" && name != "false" && name != "null"
}
