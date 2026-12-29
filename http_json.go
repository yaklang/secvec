package secvec

import (
	"strings"
	"unicode"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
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
	decimal                           ragel.JSONScalar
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

// String framing, spelling and raw flags share the same Minirehs
// transitions. The two declarations differ only in the name projection.
func compileJSONText(names *ragel.NamePlan) *ragel.JSONStringPlan {
	spec := ragel.JSONStringSpec{
		Names:              names,
		BeforeEscapedQuote: "..",
		MatchUnit:          func(v uint16) bool { return byte(v) >= 0x80 && unicode.IsLetter(rune(v)) },
	}
	if names != nil {
		spec.Spelling = &ragel.JSONSpellingSpec{ChangedOnly: true,
			Exact: []string{"@type", "$type", "__proto__"},
			Map: func(u uint16) ragel.JSONMapping {
				b, c := morpheme.ComparisonSymbol(rune(u))
				var alternate byte
				if u < 128 || u >= 256 && isCastPrintableASCII(byte(u)) {
					alternate = byte(u)
				}
				return ragel.JSONMapping{Byte: b, Tags: byte(c), Alternate: alternate}
			},
		}
	}
	for i, f := range segmentByte {
		spec.RawTags[i] = uint16(f)
	}
	p, err := ragel.CompileJSONStrings(spec)
	if err != nil {
		panic(err)
	}
	return p
}

var (
	jsonText       = compileJSONText(nil)
	jsonMemberText = compileJSONText(vecplan.JSONNames())
)

// Keep the projected content local until a colon commits the member
// role. Only a retained decoded key needs storage in the message arena.
type jsonKeyProjection struct {
	projected bool
	facts     ragel.JSONString
	spelling  ragel.JSONSpelling
	data      [256]byte
}

func jsonASCIIEnd(b []byte, i int) int { return i + ragel.JSONASCIIEnd(b[i:]) }

func (g *jsonGrammar) readStringPlan(b []byte, i int, entry *httpFieldMeta, policy, boundariesOnly bool) ([]byte, int) {
	return g.readProjectedString(b, i, entry, policy, boundariesOnly, nil)
}

func (g *jsonGrammar) readProjectedString(b []byte, i int, entry *httpFieldMeta, policy, boundariesOnly bool, key *jsonKeyProjection) ([]byte, int) {
	start := i + 1
	i = g.stringPrefix(b, start, entry, policy)
	var local ragel.JSONString
	f := &local
	var dst []byte
	if key != nil && i == start && g.state.WantsKey() {
		f = &key.facts
		jsonMemberText.ReadInto(b[i:], key.data[:], f, &key.spelling)
		key.projected = f.Closed && f.Status&ragel.Invalid == 0 && (!f.Escaped || f.Status&ragel.Overflow == 0)
	} else {
		if i == start && !g.state.WantsKey() {
			dst = g.escapedScalar.data[:]
		}
		if boundariesOnly {
			jsonText.BoundariesInto(b[i:], dst, f)
		} else {
			jsonText.ReadInto(b[i:], dst, f, nil)
		}
	}
	if f.Bytes <= len(dst) {
		dst = dst[:f.Bytes]
	}
	g.projectString(*f, i == start, boundariesOnly, dst)
	if g.state.WantsKey() {
		g.escapedScalar.n = -1
	}
	g.bad = g.bad || f.Status&ragel.Invalid != 0
	end := i + f.End
	if !f.Closed {
		return b[start:end], end
	}
	return b[start:end], end + 1
}

func jsonDigit(c byte) bool { return '0' <= c && c <= '9' }

// One compiled projection serves wire fields and embedded records. An
// exhausted decimal cannot prove an exact relation. Its complete source
// spelling and valid JSON structure remain available to the caller.
var jsonScalars = func() *ragel.JSONScalarPlan {
	p, err := ragel.CompileJSONScalars(ragel.JSONScalarSpec{FractionDigits: morpheme.MaxFractionDigits, Exponent: morpheme.MaxDecimalExponent})
	if err != nil {
		panic(err)
	}
	return p
}()

func (g *jsonGrammar) readScalar(b []byte, i int) int {
	g.value('v')
	token := jsonScalars.Scalar(b[i:])
	g.bad = g.bad || token.Status&ragel.Invalid != 0
	g.realNumber = token.Real
	g.decimal = token
	return i + token.End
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

func (f HTTPFramingOptions) containerFormat(plain bool) jsonFormat {
	if !(f.JSONContainers || f.JSONSingleQuotes || f.JSONBareKeys) || !plain {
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
	return pb.decodeJSONEnvelope(raw, plainJSONMedia(media))
}

func (pb *httpParamBatch) decodeJSONEnvelope(raw []byte, plain bool) []byte {
	if len(raw) < 4 || len(raw)%4 != 0 || raw[0] != 'e' && raw[0] != 'W' || !plain {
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

var quotedJSONBody = func() *ragel.JSONContainerPlan {
	p, err := ragel.CompileJSONContainer(ragel.JSONContainerSpec{
		Records: ragel.JSONQuotedRecord, Scalars: jsonScalars,
		Limits: ragel.GrammarLimits{Depth: inlineJSONDepth, Events: 64 << 20},
	})
	if err != nil {
		panic(err)
	}
	return p
}()

func quotedRecordStart(b []byte) bool {
	if len(b) != 0 && b[0] == '[' {
		b = b[1:]
	}
	return len(b) >= 3 && string(b[:3]) == `{\"`
}

// A nested record owns only a validated prefix of the outer string.
// The shared reader supplies raw token coordinates, order and depth.
// Keep only scoped application labels here. A failure returns the
// first unclaimed byte to the outer decoder, never the field start.
func (outer *jsonGrammar) readQuotedRecord(b []byte, start int) (int, uint8) {
	if !quotedRecordStart(b[start:]) {
		return start, 0
	}
	var reader ragel.JSONContainerReader
	_ = reader.Reset(quotedJSONBody, start)
	var event ragel.JSONEvent
	var scopes [inlineJSONDepth]struct{ keys, pending byte }
	var n, unresolved, key byte
	i := start
	for {
		used, ok, _ := reader.Next(b[i:], true, &event)
		i += used
		if !ok {
			return i, 0
		}
		if event.Kind == ragel.JSONFragment {
			return event.Start, 0
		}
		if event.Status&ragel.Invalid != 0 {
			if event.Kind == ragel.JSONKey || event.Kind == ragel.JSONStringValue {
				if text := reader.Text(); !text.Closed || text.Status&ragel.Invalid != 0 {
					return reader.QuotedPrefixEnd(), 0
				}
			}
			switch event.Kind {
			case ragel.JSONClose:
				// A matching delimiter is consumed even when the
				// preceding member was incomplete.
				if key != 0 || event.Depth == 0 || event.Array != (event.First == ']') {
					return event.Start, 0
				}
			case ragel.JSONScalarValue:
				if reader.Scalar().Kind != ragel.JSONNumber {
					return event.Start, 0
				}
			}
			return i, 0
		}
		switch event.Kind {
		case ragel.JSONColon:
			outer.quotedRecord = true
		case ragel.JSONOpen:
			if event.Depth >= len(scopes) || key != 0 {
				return event.Start, 0
			}
			scope := &scopes[event.Depth]
			scope.keys, scope.pending = 0, unresolved
		case ragel.JSONClose:
			if key != 0 || event.Depth == 0 {
				return event.Start, 0
			}
			scope := scopes[event.Depth-1]
			if scope.keys&jsonContextKey != 0 {
				unresolved = scope.pending
			}
			if event.Depth == 1 {
				if i == len(b) || b[i] != '"' || unresolved != 0 {
					return i, 0
				}
				return i, n
			}
		case ragel.JSONKey:
			text := reader.Text()
			key = jsonMetadataKey(b[text.Start:text.End])
			scope := &scopes[event.Depth-1]
			if scope.keys&key != 0 {
				return i, 0
			}
			scope.keys |= key
		case ragel.JSONStringValue:
			text := reader.Text()
			token := b[text.Start:text.End]
			switch key {
			case jsonContextKey:
				if !simpleJSONContext(token) {
					return i, 0
				}
			case jsonTypeKey:
				if n == 255 || !simpleJSONType(string(token)) {
					return i, 0
				}
				n++
				unresolved++
			}
			key = 0
		case ragel.JSONScalarValue:
			if key != 0 {
				return event.Start, 0
			}
		}
	}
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
