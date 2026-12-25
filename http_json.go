package secvec

import (
	"encoding/binary"
	"math/bits"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/morpheme"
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
	observed                          segmentFlags
	state                             ragel.JSONState
	bad                               bool
	quotedRecord                      bool
	linkedTypes                       uint8
	layoutEscapes                     uint16
	letterEscapes                     int
	dotQuote, keyEscape, keySurrogate bool
	realNumber                        bool
	decimal                           jsonDecimal
	escapedScalar                     escapedMemberValue
}

// jsonRPCShape observes only root members of a conservative JSON-RPC 2.0
// request shape. It is used for field provenance, never to validate method
// permissions or suppress a finding. Unknown extensions, escaped member
// names, batches and duplicate envelope members retain their JSON role.
type jsonRPCShape struct {
	active bool
	seen   uint8
}

const (
	rpcVersion uint8 = 1 << iota
	rpcMethod
	rpcParams
	rpcID
)

func (p *jsonRPCShape) member(key []byte, kind byte, value []byte) {
	var bit uint8
	switch string(key) {
	case "jsonrpc":
		if kind == '"' && string(value) == "2.0" {
			bit = rpcVersion
		}
	case "method":
		if kind == '"' && len(value) > 0 {
			bit = rpcMethod
		}
	case "params":
		if kind == '[' || kind == '{' {
			bit = rpcParams
		}
	case "id":
		if kind == '"' || kind == 'n' || kind == '-' || jsonDigit(kind) {
			bit = rpcID
		}
	}
	if bit == 0 || p.seen&bit != 0 {
		p.active = false
		return
	}
	p.seen |= bit
}

func (p jsonRPCShape) complete() bool {
	const required = rpcVersion | rpcMethod | rpcParams
	return p.active && p.seen&required == required
}

// Token order is shared with the structural observer. Keep evaluating
// transitions after an error so local recovery sees the correct context.
func (g *jsonGrammar) value(next byte) { g.bad = !g.state.Value(next) || g.bad }
func (g *jsonGrammar) key()            { g.bad = !g.state.Key() || g.bad }
func (g *jsonGrammar) colon()          { g.bad = !g.state.Colon() || g.bad }
func (g *jsonGrammar) comma(depth int, array bool) {
	g.bad = !g.state.Comma(depth, array) || g.bad
}
func (g *jsonGrammar) close(c byte) { g.bad = !g.state.Close(c) || g.bad }

// Consume a prefix of a JSON network report's URL during string framing.
// Stop *before* any nontrivial JSON byte so the caller can validate the
// rest normally. An encoded vertical bar can be a list separator inside
// a query value. The authority, path and parameter names never qualify.
// This is provisional until the whole report and all tracks are checked.
func reportURLPrefix(b []byte, start int) (int, bool, uint8) {
	if len(b)-start < 8 || string(b[start:start+8]) != "https://" {
		return start, false, 0
	}
	var query, value, separator bool
	var versions reportVersions
	var extra, expected uint8
	escapes := 0
	isolated := true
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
			return i, false, 0
		}
	}
	if !dot || !letter {
		return i, false, 0
	}
	for ; i < len(b); i++ {
		c := b[i]
		switch {
		case c == '"':
			versions.finish(&extra, &expected)
			if !isolated || escapes != int(expected) {
				extra = 0
			}
			return i, separator, extra
		case c <= ' ' || c >= 0x7f || c == '\\' || c == '#' || c == '|':
			return i, false, 0
		case c == '?' && !query:
			query, key = true, i+1
		case c == '&' && query:
			versions.finish(&extra, &expected)
			versions = reportVersions{}
			value, key = false, i+1
		case c == '=' && query && !value:
			if i == key {
				return i, false, 0
			}
			value = true
		case c == '%':
			if !value || i+2 >= len(b) || !isHexChar(b[i+1]) || !isHexChar(b[i+2]) {
				return i, false, 0
			}
			code := byte(unhex(b[i+1])<<4 | unhex(b[i+2]))
			escapes++
			separator = separator || code == '|'
			i += 2
			if code == '%' && i+2 < len(b) && isHexChar(b[i+1]) && isHexChar(b[i+2]) {
				versions.nested(byte(unhex(b[i+1])<<4 | unhex(b[i+2])))
				i += 2
			} else {
				versions.escape(code)
			}
		default:
			if c == ':' || query && (c == '?' || c == '/' || c == '=') {
				isolated = false
			}
			if value {
				versions.plain(c)
			}
		}
	}
	return i, false, 0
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

// readString keeps the original escaped bytes for the inline decoder.
// A bad escape is reported without discarding later, independent fields.
func (g *jsonGrammar) readString(b []byte, i int, entry *httpFieldMeta, policy bool) ([]byte, int) {
	return g.readStringPlan(b, i, entry, policy, false)
}

// Consume whole ASCII words up to a quote, escape, control or high byte.
// Borrow can mark additional lanes after a hit. Little-endian order keeps
// the first hit exact. Leave the short tail to the normal grammar.
func jsonASCIIEnd(b []byte, i int) int {
	const ones = 0x0101010101010101
	for end := len(b) - 8; i <= end; {
		word := binary.LittleEndian.Uint64(b[i : i+8])
		stop := word | (word - 0x20*ones) | ((word ^ ('"' * ones)) - ones) | ((word ^ ('\\' * ones)) - ones)
		if mask := stop & (0x80 * ones); mask != 0 {
			return i + bits.TrailingZeros64(mask)/8
		}
		i += 8
	}
	return i
}

func (g *jsonGrammar) readStringPlan(b []byte, i int, entry *httpFieldMeta, policy, boundariesOnly bool) ([]byte, int) {
	start := i + 1
	g.letterEscapes = 0
	g.dotQuote, g.keyEscape, g.keySurrogate = false, false, false
	g.layoutEscapes = 0
	g.quotedRecord, g.linkedTypes = false, 0
	i = start
	if entry != nil && policy {
		i, entry.policyList = policyListPrefix(b, start)
	} else if entry != nil {
		i, entry.querySeparator, entry.versionEscapes = reportURLPrefix(b, start)
	} else if start < len(b) && (b[start] == '{' || b[start] == '[') {
		i, g.linkedTypes = g.readQuotedRecord(b, start)
		if i != start {
			g.letterEscapes = -1
		}
	}
	runStart := i
	g.escapedScalar.n = 0
	if i != start || g.state.WantsKey() {
		g.escapedScalar.n = -1
	}
	// Prefix parsers and escapes can consume bytes outside this loop.
	// Use the full candidate set unless the entire string was observed.
	g.observed = 0
	if boundariesOnly && len(b)-i >= 8 {
		i = jsonASCIIEnd(b, i)
		if i < len(b) && b[i] == '"' {
			return b[start:i], i + 1
		}
	}
	var observed segmentFlags
	if i == start {
		observed = segmentInspected
	}
	for i < len(b) {
		if len(b)-i >= 48 && b[i] >= 32 && b[i] < 128 && b[i] != '"' && b[i] != '\\' {
			n, seen := jsonSpan.Scan(b[i:])
			observed |= segmentFlags(seen)
			i += n
			if i == len(b) {
				break
			}
		}
		c := b[i]
		if c == '"' {
			if g.keyEscape && g.escapedScalar.n >= 0 {
				g.escapedScalar.literal(b[runStart:i])
			}
			g.observed = observed
			return b[start:i], i + 1
		}
		observed |= segmentByte[c]
		switch {
		case c == '\\':
			if g.escapedScalar.n >= 0 {
				g.escapedScalar.literal(b[runStart:i])
			}
			g.keyEscape = true
			observed &^= segmentInspected
			i++
			if i == len(b) {
				break
			}
			// An escaped closing quote immediately after two dots
			// resembles a path separator on the raw track. Request an
			// independent field interpretation only for these strings.
			if b[i] == '"' && i-start >= 3 && b[i-2] == '.' && b[i-3] == '.' {
				g.dotQuote = true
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
				g.escapedScalar.n = -1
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
				if g.escapedScalar.n >= 0 {
					g.escapedScalar.unit(value)
				}
				runStart = i
				if value >= 0xd800 && value <= 0xdfff {
					g.keySurrogate = true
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

// Leave an unrecognized token untouched. The enclosing grammar owns
// recovery: a backslash in a quoted record can start an outer escape.
func jsonLiteralEnd(b []byte, i int) int {
	switch {
	case len(b)-i >= 4 && (string(b[i:i+4]) == "null" || string(b[i:i+4]) == "true"):
		return i + 4
	case len(b)-i >= 5 && string(b[i:i+5]) == "false":
		return i + 5
	}
	return i
}

// readScalar consumes exactly one number or literal. A misplaced digit
// or trailing token is diagnosed by the next grammar transition.
func (g *jsonGrammar) readScalar(b []byte, i int) int {
	g.value('v')
	g.realNumber = false
	if b[i] == 't' || b[i] == 'f' || b[i] == 'n' {
		if end := jsonLiteralEnd(b, i); end != i {
			return end
		}
		g.bad = true
		return jsonFragmentEnd(b, i)
	}
	g.decimal = jsonDecimal{negative: b[i] == '-'}
	if g.decimal.negative {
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
			g.decimal.digit(b[i])
			i++
		}
	}
	if i < len(b) && b[i] == '.' {
		g.realNumber = true
		i++
		if i == len(b) || !jsonDigit(b[i]) {
			g.bad = true
		}
		for i < len(b) && jsonDigit(b[i]) {
			g.decimal.digit(b[i])
			if g.decimal.power > -morpheme.MaxFractionDigits {
				g.decimal.power--
			} else {
				g.decimal.exhausted = true
			}
			i++
		}
	}
	if i < len(b) && (b[i] == 'e' || b[i] == 'E') {
		g.realNumber = true
		i++
		negative := i < len(b) && b[i] == '-'
		if i < len(b) && (b[i] == '+' || negative) {
			i++
		}
		if i == len(b) || !jsonDigit(b[i]) {
			g.bad = true
		}
		var exp int16
		for i < len(b) && jsonDigit(b[i]) {
			if exp > morpheme.MaxDecimalExponent/10 {
				g.decimal.exhausted = true
			} else {
				exp = exp*10 + int16(b[i]-'0')
			}
			i++
		}
		if negative {
			exp = -exp
		}
		g.decimal.power += exp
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
	case '{':
		j := i + 1
		for j < len(b) && (b[j] == ' ' || b[j] == '\t' || b[j] == '\n' || b[j] == '\r') {
			j++
		}
		return j == len(b) || b[j] == '"' || b[j] == '}'
	case '[', ']', '-':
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
	jsonContainers

	// Applied only at dispatch of a declared outer JSON container.
	jsonSingleQuotes jsonFormat = 1 << 4
	jsonBareKeys     jsonFormat = 1 << 5
)

func (f HTTPFramingOptions) containerFormat(media string) jsonFormat {
	if !(f.JSONContainers || f.JSONSingleQuotes || f.JSONBareKeys) || !plainJSONMedia(media) {
		return jsonSingle
	}
	var mode jsonFormat
	if f.JSONContainers {
		mode = jsonContainers
	}
	if f.JSONSingleQuotes {
		mode |= jsonSingleQuotes
	}
	if f.JSONBareKeys {
		mode |= jsonBareKeys
	}
	return mode
}

func jsonKeyStart(c byte) bool { return isASCIIAlphaByte(c) || c == '_' || c == '$' }

// A literal is borrowed directly from the entity. The same key/value
// machine still checks commas, colons, nested scopes and EOF. No rewriting
// of the enclosing document or second validation pass is necessary.
func (g *jsonGrammar) readExtendedToken(b []byte, i int, s *HTTPScanStats) ([]byte, int) {
	*g = jsonGrammar{state: g.state, bad: g.bad}
	if b[i] != '\'' {
		s.JSONBareKeys++
		start := i
		i++
		for i < len(b) && (jsonKeyStart(b[i]) || jsonDigit(b[i])) {
			i++
		}
		return b[start:i], i
	}
	s.JSONSingleQuoted++
	start := i + 1
	for i = start; i < len(b); {
		c := b[i]
		switch {
		case c == '\'':
			return b[start:i], i + 1
		case c == '\\' || c < 0x20:
			// No escape dialect is implied. Preserve the bytes and gap.
			g.bad = true
		case c >= utf8.RuneSelf:
			r, n := utf8.DecodeRune(b[i:])
			if n == 1 || r == '\u2028' || r == '\u2029' {
				g.bad = true
			}
			i += n
			continue
		}
		i++
	}
	g.bad = true
	return b[start:], len(b)
}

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

func plainJSONMedia(media string) bool {
	media, _, _ = strings.Cut(media, ";")
	media = strings.TrimSpace(media)
	return media == "application/json" || media == "text/json"
}

// A container starts with '{' or '['. Check the leading sextet before
// reserving space. Decode at most once and leave the full original body
// for normal inspection if a quantum is invalid. The strict decoder
// checks tail bits but skips CR/LF. The exact decoded length for this
// many quanta rules out those skipped bytes and keeps offsets invertible.
func (pb *httpParamBatch) decodeBase64JSON(raw []byte, media string) []byte {
	if len(raw) < 4 || len(raw)%4 != 0 || raw[0] != 'e' && raw[0] != 'W' || !plainJSONMedia(media) {
		return nil
	}
	n := len(raw) / 4 * 3
	if raw[len(raw)-1] == '=' {
		n--
		if raw[len(raw)-2] == '=' {
			n--
		}
	}
	if n > pb.regions.decodeBytes {
		pb.stats.mark(HTTPBodyDecodeLimit)
		return nil
	}
	dst := pb.decodeSpace(n)[:n]
	if m, err := strictHTTPBase64.Decode(dst, raw); err != nil || m != n || dst[0] != '{' && dst[0] != '[' {
		return nil
	}
	pb.stats.Base64JSONBytes = len(raw)
	return dst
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

func jsonMetadataKey(k []byte) uint8 {
	switch string(k) {
	case "@type":
		return jsonTypeKey
	case "@context":
		return jsonContextKey
	}
	return 0
}

func (s *jsonScope) metadataKey(k []byte) {
	mask := jsonMetadataKey(k)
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
	return simpleDNSName(v)
}

func simpleDNSName(v []byte) bool {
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
	return simpleJSONType(field.value)
}

// readQuotedRecord reuses the field grammar while consuming the containing
// string. An opening member selects the decoder even if later syntax is
// incomplete. Only a complete record can establish scoped type labels.
// Unsupported escapes or excessive depth return the first unconsumed
// outer byte to readString without skipping or restarting the field.
func (outer *jsonGrammar) readQuotedRecord(b []byte, start int) (int, uint8) {
	i := start
	if b[i] == '[' {
		i++
	}
	if len(b)-i < 3 || string(b[i:i+3]) != `{\"` {
		return start, 0
	}
	var g jsonGrammar
	type scope struct {
		open, keys, pending byte
	}
	var stack [inlineJSONDepth]scope
	var n, unresolved, key byte
	depth := 0
	i = start
	for i < len(b) && !g.bad {
		c := b[i]
		switch c {
		case ' ':
			i++
		case ':':
			g.colon()
			if !g.bad {
				outer.quotedRecord = true
			}
			i++
		case ',':
			g.comma(depth, stack[depth-1].open == '[')
			i++
		case '{', '[':
			if depth == len(stack) || key != 0 {
				return i, 0
			}
			g.value(c)
			stack[depth] = scope{open: c, pending: unresolved}
			depth++
			i++
		case '}', ']':
			s := stack[depth-1]
			if c == '}' && s.open != '{' || c == ']' && s.open != '[' || key != 0 {
				return i, 0
			}
			g.close(c)
			// A context can occur after a label. Resolve only labels
			// introduced in this object or its descendants, never siblings.
			if s.keys&jsonContextKey != 0 {
				unresolved = s.pending
			}
			i++
			depth--
			if depth == 0 {
				if g.bad || i == len(b) || b[i] != '"' || unresolved != 0 {
					return i, 0
				}
				return i, n
			}
		case '\\':
			if i+1 == len(b) || b[i+1] != '"' {
				return i, 0
			}
			i += 2
			beg := i
			for i < len(b) && b[i] != '\\' && b[i] != '"' {
				if b[i] < ' ' {
					return i, 0
				}
				if b[i] >= utf8.RuneSelf {
					_, width := utf8.DecodeRune(b[i:])
					if width == 1 {
						return i, 0
					}
					i += width
				} else {
					i++
				}
			}
			if i+1 >= len(b) || b[i] != '\\' || b[i+1] != '"' {
				return i, 0
			}
			token := b[beg:i]
			i += 2
			if g.state.WantsKey() {
				g.key()
				key = jsonMetadataKey(token)
				s := &stack[depth-1]
				if s.keys&key != 0 {
					return i, 0
				}
				s.keys |= key
			} else {
				g.value('v')
				switch key {
				case jsonContextKey:
					if !simpleJSONContext(token) {
						return i, 0
					}
				case jsonTypeKey:
					if n == 255 || len(token) > 63 || !simpleJSONType(string(token)) {
						return i, 0
					}
					n++
					unresolved++
				}
				key = 0
			}
		default:
			if key != 0 {
				return i, 0
			}
			if c == '-' || jsonDigit(c) {
				i = g.readScalar(b, i)
				continue
			}
			end := jsonLiteralEnd(b, i)
			if end == i {
				return i, 0
			}
			i = end
			g.value('v')
		}
	}
	return i, 0
}

func simpleJSONType(name string) bool {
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

// scalarMemberNames tracks only reserved names with a directly assigned
// quoted label. A duplicate, escaped spelling or container loses this
// proof, including when a nested member emits no field of its own.
type scalarMemberNames struct {
	slots       [2]int
	names       [2][]byte
	seen, label uint8
	ambiguous   bool
}

func scalarMemberBit(k []byte) uint8 {
	switch string(k) {
	case "constructor":
		return 1
	case "prototype":
		return 2
	}
	return 0
}

func (p *scalarMemberNames) key(k []byte, escaped bool, index int) {
	if escaped || string(k) == "__proto__" {
		p.ambiguous = true
		return
	}
	bit := scalarMemberBit(k)
	if bit == 0 {
		return
	}
	p.ambiguous = p.ambiguous || p.seen&bit != 0
	p.seen |= bit
	p.slots[bit-1], p.names[bit-1] = index, k
}

func (p *scalarMemberNames) value(k, v []byte, index int) {
	bit := scalarMemberBit(k)
	if bit != 0 && p.seen&bit != 0 && p.slots[bit-1]+1 == index && simpleJSONType(string(v)) {
		p.label |= bit
	}
}

func (p *scalarMemberNames) bind(b *httpParamBatch) {
	if p.ambiguous || p.seen == 0 || p.seen != p.label || len(b.views.fields) < len(b.slots) {
		return
	}
	for bit := uint8(1); bit <= 2; bit++ {
		if p.seen&bit == 0 {
			continue
		}
		i := p.slots[bit-1]
		if i+1 >= len(b.slots) || b.slots[i].name != string(p.names[bit-1]) {
			return
		}
		m, next := &b.views.fields[i], &b.views.fields[i+1]
		if m.component != httpNameOnly || m.broken || m.conflict || m.truncated || next.container != httpJSON || !next.semanticValue() ||
			next.conflict || next.depth != m.depth || next.scope != m.scope || next.parent != m.parent || b.slots[i+1].name != b.slots[i].name {
			return
		}
	}
	// Restore the original key bytes only once the complete grammar
	// has established ownership. No synthetic member becomes evidence.
	// Inspect all scalar values and siblings independently.
	for bit := uint8(1); bit <= 2; bit++ {
		if p.seen&bit == 0 {
			continue
		}
		i := p.slots[bit-1]
		b.slots[i].value = b.slots[i].name
		b.rawSlices[i] = p.names[bit-1]
		b.views.fields[i].argument = 0
		b.views.fields[i].identifier = true
		b.regions.inlineName = true
	}
}

// Only a fully declared plain text record admits an inferred binding.
func plainTextDocument(contentType string) bool {
	media, params, _ := strings.Cut(contentType, ";")
	return strings.TrimSpace(media) == "text/plain" && (params == "" || strings.TrimSpace(params) == "charset=utf-8" || strings.TrimSpace(params) == "charset=us-ascii")
}
