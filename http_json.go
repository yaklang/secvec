package secvec

import (
	"strings"
	"unicode/utf8"
)

// Validate tokens as they are extracted. Parent containers are tracked
// by the leaf scanner, so no parse tree or second validation pass is needed.
type jsonGrammar struct {
	state byte
	bad   bool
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
func (g *jsonGrammar) readString(b []byte, i int) ([]byte, int) {
	start := i + 1
	for i = start; i < len(b); {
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
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				i++
			case 'u':
				i++
				for j := 0; j < 4; j++ {
					if i == len(b) || unhex(b[i]) < 0 {
						g.bad = true
						break
					}
					i++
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
	case "application/json", "text/json":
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
