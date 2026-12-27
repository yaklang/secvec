package secvec

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"math"
	"math/bits"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec/internal/asciispan"
)

// HTTPGraphQLFlags records GraphQL protocol-level abuse and amplification patterns.
type HTTPGraphQLFlags uint8

const (
	HTTPGraphQLIntrospection      HTTPGraphQLFlags = 1 << iota // __schema / __type deep introspection
	HTTPGraphQLAliasAmplification                              // excessive aliased field batching in one operation
	HTTPGraphQLDirectiveOverload                               // directive chaining bomb (@a @a @a...)
	HTTPGraphQLDepthExcess                                     // selection set nesting depth > 15
	HTTPGraphQLManyAliases                                     // many aliases, without requiring repeated execution
)

// HTTPXMLFlags records XML/SOAP structural evasion and entity expansion hazards.
type HTTPXMLFlags uint8

const (
	HTTPXMLExternalEntity  HTTPXMLFlags = 1 << iota // DOCTYPE/ENTITY with SYSTEM/PUBLIC or parameter entity %
	HTTPXMLBillionLaughs                            // nested entity-to-entity expansion chain
	HTTPXMLCDATASplit                               // adjacent/split <![CDATA[...]]> blocks inside one element
	HTTPXMLCharEntityObfus                          // numeric &#...; / &#x...; character-reference obfuscation
)

const maxAntiPaddingSentinelBytes = 4 << 20 // 4 MiB bounded tail sentinel sweep budget

// isRecognizablePlaintextContainer checks whether a body claiming compressed Content-Encoding
// is actually an already-inflated UTF-8 JSON, Form, XML, or Multipart payload with no NUL bytes.
func isRecognizablePlaintextContainer(raw []byte, contentType string) bool {
	trim := trimASCIISpaceBytes(raw)
	if len(trim) < 2 {
		return false
	}
	sample := trim[:min(len(trim), 512)]
	if bytes.IndexByte(sample, 0) >= 0 || !utf8.Valid(sample) {
		return false
	}
	switch {
	case (trim[0] == '{' && trim[len(trim)-1] == '}') || (trim[0] == '[' && trim[len(trim)-1] == ']'):
		return true
	case bytes.HasPrefix(trim, []byte("<?xml")) || bytes.HasPrefix(trim, []byte("<soap")) || bytes.HasPrefix(trim, []byte("<Envelope")):
		return true
	case len(trim) > 8 && trim[0] == '-' && trim[1] == '-' && strings.Contains(contentType, "multipart/"):
		return true
	case strings.Contains(contentType, "x-www-form-urlencoded") && bytes.IndexByte(sample, '=') > 0:
		return true
	default:
		return false
	}
}

// decodeRFC2047Word decodes MIME encoded-word tokens (=?charset?B?...?= or =?charset?Q?...?=)
// used to smuggle filenames/parameters past naive header/multipart filters.
func decodeRFC2047Word(src []byte, pb *httpParamBatch) ([]byte, bool) {
	idx := bytes.Index(src, []byte("=?"))
	if idx < 0 {
		return nil, false
	}
	out := pb.decodeSpace(min(len(src)*2, 512))
	changed := false
	rem := src
	for len(rem) > 0 {
		start := bytes.Index(rem, []byte("=?"))
		if start < 0 {
			out = append(out, rem...)
			break
		}
		out = append(out, rem[:start]...)
		rest := rem[start+2:]
		q1 := bytes.IndexByte(rest, '?')
		if q1 <= 0 || q1+3 >= len(rest) || rest[q1+2] != '?' {
			out = append(out, rem[start:start+2]...)
			rem = rest
			continue
		}
		enc := asciiLowerLUT[rest[q1+1]]
		payloadAndEnd := rest[q1+3:]
		end := bytes.Index(payloadAndEnd, []byte("?="))
		if end < 0 {
			out = append(out, rem[start:]...)
			break
		}
		encoded := payloadAndEnd[:end]
		switch enc {
		case 'b':
			var decBuf [384]byte
			if base64.StdEncoding.DecodedLen(len(encoded)) <= len(decBuf) {
				if n, err := base64.StdEncoding.Decode(decBuf[:], encoded); err == nil && n > 0 {
					out = append(out, decBuf[:n]...)
					changed = true
				} else {
					out = append(out, rem[start:start+2+q1+3+end+2]...)
				}
			}
		case 'q':
			for i := 0; i < len(encoded); i++ {
				if encoded[i] == '_' {
					out = append(out, ' ')
				} else if encoded[i] == '=' && i+2 < len(encoded) {
					hi, ok1 := hexNibble(encoded[i+1])
					lo, ok2 := hexNibble(encoded[i+2])
					if ok1 && ok2 {
						out = append(out, (hi<<4)|lo)
						i += 2
						continue
					}
					out = append(out, encoded[i])
				} else {
					out = append(out, encoded[i])
				}
			}
			changed = true
		default:
			out = append(out, rem[start:start+2+q1+3+end+2]...)
		}
		rem = payloadAndEnd[end+2:]
	}
	return out, changed
}

// decodeRFC2231Value strips charset'lang' prefix and percent-decodes RFC 2231 extended parameter values
// (e.g. UTF-8”..%2F..%2Fshell.jsp) when percent escapes are present.
func decodeRFC2231Value(src []byte, pb *httpParamBatch) ([]byte, bool) {
	val := src
	if q1 := bytes.IndexByte(val, '\''); q1 >= 0 {
		if q2 := bytes.IndexByte(val[q1+1:], '\''); q2 >= 0 {
			val = val[q1+1+q2+1:]
		}
	}
	if bytes.IndexByte(val, '%') < 0 {
		return nil, false
	}
	out := pb.decodeSpace(len(val))
	changed := false
	for i := 0; i < len(val); i++ {
		if val[i] == '%' && i+2 < len(val) {
			hi, ok1 := hexNibble(val[i+1])
			lo, ok2 := hexNibble(val[i+2])
			if ok1 && ok2 {
				out = append(out, (hi<<4)|lo)
				i += 2
				changed = true
				continue
			}
		}
		out = append(out, val[i])
	}
	return out, changed
}

// unescapeJSONRawSlice unescapes JSON backslash escapes (\n, \", \\, \uXXXX including UTF-16 surrogate pairs).
// Returns (decoded, hasMetacharEscape) only when at least one escape was decoded.
func unescapeJSONRawSlice(src []byte, pb *httpParamBatch, maxOut int) ([]byte, bool) {
	if bytes.IndexByte(src, '\\') < 0 {
		return nil, false
	}
	return decodeEscapedSlice(src, pb, maxOut, nil)
}

// The key caller already knows an escape is present. Collect its
// optional mixed-script form at the existing decoder events. A raw
// non-ASCII byte or a non-Unicode escape cannot supply the form.
func decodeEscapedSlice(src []byte, pb *httpParamBatch, maxOut int, form *morpheme.ShortSpelling) ([]byte, bool) {
	capHint := min(len(src), maxOut)
	out := pb.decodeSpace(capHint)
	changed := false
	metaEscaped := false
	for i := 0; i < len(src) && len(out) < maxOut; i++ {
		if src[i] != '\\' || i+1 >= len(src) {
			if form != nil {
				form.Add(rune(src[i]))
			}
			out = append(out, src[i])
			continue
		}
		i++
		changed = true
		if form != nil && src[i] != 'u' {
			form.Add(0)
		}
		switch src[i] {
		case '"', '\\', '/':
			out = append(out, src[i])
			metaEscaped = true
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			if i+4 < len(src) {
				if r1, ok := parseHexUint16(src[i+1 : i+5]); ok {
					i += 4
					r := rune(r1)
					if utf16.IsSurrogate(r) && i+6 < len(src) && src[i+1] == '\\' && src[i+2] == 'u' {
						if r2, ok2 := parseHexUint16(src[i+3 : i+7]); ok2 {
							if dec := utf16.DecodeRune(r, rune(r2)); dec != utf8.RuneError {
								r = dec
								i += 6
							}
						}
					}
					if form != nil {
						form.Add(r)
					}
					if r < 0x80 && isExploitMetaByte(byte(r)) {
						metaEscaped = true
					}
					var u8 [4]byte
					n := utf8.EncodeRune(u8[:], r)
					if len(out)+n <= maxOut {
						out = append(out, u8[:n]...)
					}
					continue
				}
			}
			out = append(out, 'u')
		case 'x':
			// Non-standard \xXX hex escape used in Fastjson evasion
			if i+2 < len(src) {
				hi, ok1 := hexNibble(src[i+1])
				lo, ok2 := hexNibble(src[i+2])
				if ok1 && ok2 {
					b := (hi << 4) | lo
					if isExploitMetaByte(b) {
						metaEscaped = true
					}
					out = append(out, b)
					i += 2
					continue
				}
			}
			out = append(out, 'x')
		default:
			out = append(out, src[i])
		}
	}
	if !changed {
		return nil, false
	}
	return out, metaEscaped
}

func parseHexUint16(b []byte) (uint16, bool) {
	if len(b) != 4 {
		return 0, false
	}
	var v uint16
	for i := 0; i < 4; i++ {
		n, ok := hexNibble(b[i])
		if !ok {
			return 0, false
		}
		v = (v << 4) | uint16(n)
	}
	return v, true
}

func isExploitMetaByte(b byte) bool {
	switch b {
	case '@', '$', '_', '<', '>', '\'', '"', '`', ';', '|', '(', ')', '{', '}', '[', ']', '/', '\\', ':', '%', '=', '&', '!':
		return true
	default:
		return b < 0x20
	}
}

// emitHPPJoinedViews synthesizes comma-concatenated parameter views (ASP.NET / Express / legacy CGI
// HTTP Parameter Pollution behavior) ONLY when 2..16 repeated parameters share the exact same key
// in [slotStart, len(pb.slots)) and carry operator or comment delimiters across fragments.
func (pb *httpParamBatch) emitHPPJoinedViews(loc ParamLocation, slotStart int) {
	end := len(pb.slots)
	n := end - slotStart
	if n < 2 {
		return
	}
	// Bounded scan over up to first 64 parameters in this container.
	// Fast O(N) 128-bit bloom filter skips O(N^2) comparison when all keys are distinct.
	scanEnd := min(end, slotStart+64)
	var seen, dup [2]uint64
	for i := slotStart; i < scanEnd; i++ {
		if pb.slots[i].loc != loc {
			continue
		}
		key := pb.slots[i].name
		if len(key) == 0 || key == "_raw" {
			continue
		}
		h := (uint64(key[0])*131 + uint64(key[len(key)-1])*17 + uint64(len(key))) & 127
		bit := uint64(1) << (h & 63)
		w := h >> 6
		if seen[w]&bit != 0 {
			dup[w] |= bit
		} else {
			seen[w] |= bit
		}
	}
	if (dup[0] | dup[1]) == 0 {
		return
	}
	var visited [64]bool
	for i := slotStart; i < scanEnd; i++ {
		if visited[i-slotStart] || pb.slots[i].loc != loc {
			continue
		}
		key := pb.slots[i].name
		if len(key) == 0 || key == "_raw" {
			continue
		}
		h := (uint64(key[0])*131 + uint64(key[len(key)-1])*17 + uint64(len(key))) & 127
		if dup[h>>6]&(uint64(1)<<(h&63)) == 0 || strings.HasPrefix(key, "hpp@") {
			continue
		}
		occurrences := 1
		hasDistinct := false
		totalLen := len(pb.rawSlices[i])
		opFragments := 0
		checkedFirst := false
		for j := i + 1; j < scanEnd; j++ {
			if pb.slots[j].loc == loc && pb.slots[j].name == key {
				if !checkedFirst {
					checkedFirst = true
					if hasHPPSplitOperator(pb.rawSlices[i]) {
						opFragments++
					}
				}
				visited[j-slotStart] = true
				occurrences++
				if !bytes.Equal(pb.rawSlices[j], pb.rawSlices[i]) {
					hasDistinct = true
				}
				if occurrences <= 16 {
					totalLen += 1 + len(pb.rawSlices[j])
					if hasHPPSplitOperator(pb.rawSlices[j]) {
						opFragments++
					}
				}
			}
		}
		if occurrences < 2 || !hasDistinct || opFragments < 2 || totalLen > 4096 {
			continue
		}
		pb.stats.HPPMergedGroups++
		joined := pb.decodeSpace(totalLen)
		joined = append(joined, pb.rawSlices[i]...)
		added := 1
		for j := i + 1; j < scanEnd && added < 16; j++ {
			if pb.slots[j].loc == loc && pb.slots[j].name == key {
				joined = append(joined, ',')
				joined = append(joined, pb.rawSlices[j]...)
				added++
			}
		}
		hppName := pb.partName("hpp@", key)
		pb.addBytes(loc, hppName, pb.fieldString(joined), joined)
	}
}

func hasHPPSplitOperator(b []byte) bool {
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c == '%' && i+2 < len(b) {
			hi, ok1 := hexNibble(b[i+1])
			lo, ok2 := hexNibble(b[i+2])
			if ok1 && ok2 {
				c = (hi << 4) | lo
				i += 2
			}
		}
		switch c {
		case '\'', '"', '`', '<', '>', '*', '/', ';', '|', '$', '{', '}', '(', ')', '\\':
			return true
		}
	}
	return false
}

type xmlEntityDef struct {
	name, val []byte
}

// inspectXMLAndSOAPSupplementary extracts obfuscated XML/SOAP constructs (CDATA-split payloads,
// numeric/custom entity expansions, DOCTYPE external/Billion-Laughs entities, and non-trivial leaves
// inside large SOAP/XML envelopes) while keeping the primary _body XML region intact.
func (pb *httpParamBatch) inspectXMLAndSOAPSupplementary(body []byte, limit int) int {
	if len(body) < 8 || bytes.IndexByte(body, '<') < 0 {
		return 0
	}
	var entities [16]xmlEntityDef
	numEntities := 0
	var xmlFlags HTTPXMLFlags
	largeEnvelope := len(body) >= 768 || containsMIMEFoldASCII(body[:min(len(body), 512)], ":envelope") ||
		containsMIMEFoldASCII(body[:min(len(body), 512)], "<java")

	added := 0
	maxOut := maxDeobfuscatedHTTPBodyBytes
	if pb.regions != nil && pb.regions.screen && pb.regions.decodeBytes > 0 {
		maxOut = pb.regions.decodeBytes
	}

	// Pass 1: Scan <!DOCTYPE / <!ENTITY declarations if present
	if dIdx := bytes.Index(body[:min(len(body), 8192)], []byte("<!")); dIdx >= 0 {
		scan := body[dIdx:min(len(body), dIdx+16384)]
		pos := 0
		for pos < len(scan) {
			eIdx := bytes.Index(scan[pos:], []byte("<!ENTITY"))
			if eIdx < 0 {
				eIdx = bytes.Index(scan[pos:], []byte("<!entity"))
			}
			if eIdx < 0 {
				break
			}
			rest := scan[pos+eIdx+8:]
			gt := bytes.IndexByte(rest, '>')
			if gt < 0 {
				break
			}
			decl := trimASCIISpaceBytes(rest[:gt])
			pos += eIdx + 8 + gt + 1

			isParam := false
			if len(decl) > 0 && decl[0] == '%' {
				isParam = true
				xmlFlags |= HTTPXMLExternalEntity
				decl = trimASCIISpaceBytes(decl[1:])
			}
			sp := bytes.IndexAny(decl, " \t\r\n")
			if sp <= 0 {
				continue
			}
			eName := decl[:sp]
			eRem := trimASCIISpaceBytes(decl[sp+1:])
			if httpHasPrefixFold(eRem, "SYSTEM") || httpHasPrefixFold(eRem, "PUBLIC") {
				xmlFlags |= HTTPXMLExternalEntity
				if qIdx := bytes.IndexAny(eRem, "\"'"); qIdx >= 0 {
					q := eRem[qIdx]
					after := eRem[qIdx+1:]
					if qEnd := bytes.IndexByte(after, q); qEnd > 0 && added < limit {
						uri := after[:qEnd]
						pb.addBytes(LocBody, "xml@entity_uri", pb.fieldString(uri), uri)
						added++
					}
				}
				continue
			}
			if !isParam && len(eRem) >= 2 && (eRem[0] == '"' || eRem[0] == '\'') {
				q := eRem[0]
				if qEnd := bytes.IndexByte(eRem[1:], q); qEnd >= 0 {
					val := eRem[1 : 1+qEnd]
					// Check if entity value expands other entities (&other;) -> Billion Laughs / chained entity obfuscation
					if bytes.Count(val, []byte("&")) >= 2 {
						xmlFlags |= HTTPXMLBillionLaughs
					} else if len(val) >= 256 && bytes.Count(body[dIdx:], []byte("&")) >= 2 {
						xmlFlags |= HTTPXMLBillionLaughs
					} else if amp := bytes.IndexByte(val, '&'); amp >= 0 {
						for k := 0; k < numEntities; k++ {
							if bytes.Contains(val[amp:], entities[k].name) {
								xmlFlags |= HTTPXMLBillionLaughs
								break
							}
						}
					}
					if numEntities < len(entities) && len(eName) <= 32 && len(val) <= 256 {
						entities[numEntities] = xmlEntityDef{name: eName, val: val}
						numEntities++
					}
				}
			}
		}
	}

	// Pass 2: Walk elements, attributes, and leaf text/CDATA content
	var curTag []byte
	i := 0
	n := min(len(body), maxOut)
	for i < n && added < limit {
		lt := bytes.IndexByte(body[i:n], '<')
		if lt < 0 {
			break
		}
		i += lt
		if i+9 <= n && bytes.HasPrefix(body[i:n], []byte("<![CDATA[")) {
			i += 9
			endCD := bytes.Index(body[i:n], []byte("]]>"))
			if endCD < 0 {
				break
			}
			i += endCD + 3
			continue
		}
		if i+4 <= n && bytes.HasPrefix(body[i:n], []byte("<!--")) {
			endC := bytes.Index(body[i+4:n], []byte("-->"))
			if endC < 0 {
				break
			}
			i += 4 + endC + 3
			continue
		}
		if i+2 <= n && (body[i+1] == '?' || body[i+1] == '!') {
			gt := bytes.IndexByte(body[i+2:n], '>')
			if gt < 0 {
				break
			}
			i += 2 + gt + 1
			continue
		}
		if i+2 <= n && body[i+1] == '/' {
			gt := bytes.IndexByte(body[i+2:n], '>')
			if gt < 0 {
				break
			}
			i += 2 + gt + 1
			curTag = nil
			continue
		}
		// Start tag: <tag attr="val"...>
		gt := findXMLTagEnd(body[i+1 : n])
		if gt < 0 {
			break
		}
		tagContent := body[i+1 : i+1+gt]
		selfClosing := len(tagContent) > 0 && tagContent[len(tagContent)-1] == '/'
		if selfClosing {
			tagContent = tagContent[:len(tagContent)-1]
		}
		sp := bytes.IndexAny(tagContent, " \t\r\n")
		var attrs []byte
		if sp >= 0 {
			curTag = stripXMLNamespace(tagContent[:sp])
			attrs = tagContent[sp+1:]
		} else {
			curTag = stripXMLNamespace(tagContent)
		}
		// Inspect security-relevant attributes (class/method in XMLDecoder, href/src/schemaLocation, or entity-escaped attributes)
		if len(attrs) > 0 && added < limit {
			added += pb.extractInterestingXMLAttrs(curTag, attrs, entities[:numEntities], &xmlFlags, limit-added)
		}
		i += 1 + gt + 1
		if selfClosing {
			curTag = nil
			continue
		}

		// Collect contiguous leaf text + CDATA + comment-interleaved segments up to next child open or closing tag
		leafStart := i
		cdataCount := 0
		hasCharOrCustomEntity := false
		pos := i
		isLeaf := false
		for pos < n {
			if body[pos] == '<' {
				if pos+9 <= n && bytes.HasPrefix(body[pos:n], []byte("<![CDATA[")) {
					endCD := bytes.Index(body[pos+9:n], []byte("]]>"))
					if endCD < 0 {
						break
					}
					cdataCount++
					pos += 9 + endCD + 3
					continue
				}
				if pos+4 <= n && bytes.HasPrefix(body[pos:n], []byte("<!--")) {
					endC := bytes.Index(body[pos+4:n], []byte("-->"))
					if endC < 0 {
						break
					}
					pos += 4 + endC + 3
					continue
				}
				if pos+2 <= n && body[pos+1] == '/' {
					isLeaf = true
				}
				break
			}
			if body[pos] == '&' {
				if pos+2 < n && body[pos+1] == '#' {
					hasCharOrCustomEntity = true
				} else if numEntities > 0 {
					for k := 0; k < numEntities; k++ {
						if bytes.HasPrefix(body[pos+1:n], entities[k].name) &&
							pos+1+len(entities[k].name) < n && body[pos+1+len(entities[k].name)] == ';' {
							hasCharOrCustomEntity = true
							break
						}
					}
				}
			}
			pos++
		}
		if !isLeaf || pos <= leafStart {
			continue
		}
		rawLeaf := body[leafStart:pos]
		i = pos
		if cdataCount >= 2 {
			xmlFlags |= HTTPXMLCDATASplit
		}
		if hasCharOrCustomEntity {
			xmlFlags |= HTTPXMLCharEntityObfus
		}

		needsReassembly := cdataCount >= 2 || (cdataCount == 1 && len(rawLeaf) > cdataCount*12 && !bytes.HasPrefix(trimASCIISpaceBytes(rawLeaf), []byte("<![CDATA["))) || hasCharOrCustomEntity
		if needsReassembly && len(rawLeaf) <= 8192 && added < limit {
			dec := pb.reassembleXMLLeaf(rawLeaf, entities[:numEntities], 4096)
			if len(dec) > 0 {
				slotName := "xml@leaf"
				if len(curTag) > 0 && len(curTag) <= 32 {
					slotName = pb.partName("xml@", pb.fieldString(curTag))
				}
				pb.addBytes(LocBody, slotName, pb.fieldString(dec), dec)
				added++
			}
		} else if largeEnvelope && added < limit {
			val := trimASCIISpaceBytes(rawLeaf)
			if cdataCount == 1 && bytes.HasPrefix(val, []byte("<![CDATA[")) && bytes.HasSuffix(val, []byte("]]>")) {
				val = val[9 : len(val)-3]
			}
			if len(val) >= 4 && len(val) <= 4096 && hasInterestingXMLLeafBytes(val) {
				slotName := "xml@leaf"
				if len(curTag) > 0 && len(curTag) <= 32 {
					slotName = pb.partName("xml@", pb.fieldString(curTag))
				}
				pb.addBytes(LocBody, slotName, pb.fieldString(val), val)
				added++
			}
		}
	}
	pb.stats.XMLFlags |= xmlFlags
	return added
}

func findXMLTagEnd(b []byte) int {
	var quote byte
	for i := 0; i < len(b); i++ {
		if quote != 0 {
			if b[i] == quote {
				quote = 0
			}
			continue
		}
		if b[i] == '"' || b[i] == '\'' {
			quote = b[i]
		} else if b[i] == '>' {
			return i
		}
	}
	return -1
}

func stripXMLNamespace(tag []byte) []byte {
	if c := bytes.IndexByte(tag, ':'); c >= 0 && c+1 < len(tag) {
		return tag[c+1:]
	}
	return tag
}

func hasInterestingXMLLeafBytes(b []byte) bool {
	for i := 0; i < len(b); i++ {
		switch b[i] {
		case '\'', '"', '`', '$', '{', '}', '(', ')', ';', '|', '<', '>', '%', '\\':
			return true
		}
	}
	return bytes.Contains(b, []byte("..")) || bytes.Contains(b, []byte("://")) ||
		bytes.Contains(b, []byte("rO0AB")) || bytes.Contains(b, []byte("H4sI")) || bytes.Contains(b, []byte("gAS")) || bytes.Contains(b, []byte("eJ"))
}

func (pb *httpParamBatch) extractInterestingXMLAttrs(tag, attrs []byte, entities []xmlEntityDef, xmlFlags *HTTPXMLFlags, limit int) int {
	added := 0
	rem := attrs
	for len(rem) > 0 && added < limit {
		rem = trimASCIISpaceBytes(rem)
		eq := bytes.IndexByte(rem, '=')
		if eq <= 0 {
			break
		}
		aName := stripXMLNamespace(trimASCIISpaceBytes(rem[:eq]))
		rem = trimASCIISpaceBytes(rem[eq+1:])
		if len(rem) == 0 || (rem[0] != '"' && rem[0] != '\'') {
			break
		}
		q := rem[0]
		qEnd := bytes.IndexByte(rem[1:], q)
		if qEnd < 0 {
			break
		}
		aVal := rem[1 : 1+qEnd]
		rem = rem[1+qEnd+1:]
		hasNumEnt := bytes.Contains(aVal, []byte("&#"))
		interestingAttr := hasNumEnt || httpEqualFold(aName, "href") || httpEqualFold(aName, "src") ||
			httpEqualFold(aName, "schemalocation") || httpEqualFold(aName, "class") ||
			(httpEqualFold(tag, "void") && httpEqualFold(aName, "method")) ||
			(len(aName) > 2 && httpHasPrefixFold(aName, "on"))
		if !interestingAttr || len(aVal) == 0 || len(aVal) > 2048 {
			continue
		}
		if hasNumEnt {
			*xmlFlags |= HTTPXMLCharEntityObfus
			dec := pb.decodeXMLEntities(aVal, entities, 2048)
			aVal = dec
		}
		pb.addBytes(LocBody, pb.partName("xml@", pb.fieldString(aName)), pb.fieldString(aVal), aVal)
		added++
	}
	return added
}

func (pb *httpParamBatch) reassembleXMLLeaf(raw []byte, entities []xmlEntityDef, maxOut int) []byte {
	buf := pb.decodeSpace(min(len(raw)+64, maxOut))
	i := 0
	for i < len(raw) && len(buf) < maxOut {
		if i+9 <= len(raw) && bytes.HasPrefix(raw[i:], []byte("<![CDATA[")) {
			endCD := bytes.Index(raw[i+9:], []byte("]]>"))
			if endCD < 0 {
				break
			}
			take := min(endCD, maxOut-len(buf))
			buf = append(buf, raw[i+9:i+9+take]...)
			i += 9 + endCD + 3
			continue
		}
		if i+4 <= len(raw) && bytes.HasPrefix(raw[i:], []byte("<!--")) {
			endC := bytes.Index(raw[i+4:], []byte("-->"))
			if endC < 0 {
				break
			}
			i += 4 + endC + 3
			continue
		}
		if raw[i] == '&' {
			semi := bytes.IndexByte(raw[i+1:min(len(raw), i+40)], ';')
			if semi > 0 {
				ref := raw[i+1 : i+1+semi]
				if r, ok := resolveXMLEntityRune(ref); ok {
					var u8 [4]byte
					n := utf8.EncodeRune(u8[:], r)
					if len(buf)+n <= maxOut {
						buf = append(buf, u8[:n]...)
					}
					i += 1 + semi + 1
					continue
				}
				matchedCustom := false
				for _, ent := range entities {
					if bytes.Equal(ref, ent.name) {
						take := min(len(ent.val), maxOut-len(buf))
						buf = append(buf, ent.val[:take]...)
						i += 1 + semi + 1
						matchedCustom = true
						break
					}
				}
				if matchedCustom {
					continue
				}
			}
		}
		buf = append(buf, raw[i])
		i++
	}
	return buf
}

func (pb *httpParamBatch) decodeXMLEntities(raw []byte, entities []xmlEntityDef, maxOut int) []byte {
	return pb.reassembleXMLLeaf(raw, entities, maxOut)
}

func resolveXMLEntityRune(ref []byte) (rune, bool) {
	switch string(ref) {
	case "lt":
		return '<', true
	case "gt":
		return '>', true
	case "amp":
		return '&', true
	case "quot":
		return '"', true
	case "apos":
		return '\'', true
	}
	if len(ref) >= 2 && ref[0] == '#' {
		var val uint64
		if ref[1] == 'x' || ref[1] == 'X' {
			if len(ref) < 3 || len(ref) > 8 {
				return 0, false
			}
			for i := 2; i < len(ref); i++ {
				nib, ok := hexNibble(ref[i])
				if !ok {
					return 0, false
				}
				val = (val << 4) | uint64(nib)
			}
		} else {
			if len(ref) > 9 {
				return 0, false
			}
			for i := 1; i < len(ref); i++ {
				if ref[i] < '0' || ref[i] > '9' {
					return 0, false
				}
				val = val*10 + uint64(ref[i]-'0')
			}
		}
		if val > 0 && val <= utf8.MaxRune && !utf16.IsSurrogate(rune(val)) {
			return rune(val), true
		}
	}
	return 0, false
}

// looksLikeGraphQLQuery identifies a GraphQL operation document (either raw application/graphql
// or the string value of a "query" key in a GraphQL JSON envelope).
func looksLikeGraphQLQuery(doc []byte) bool {
	s := trimASCIISpaceBytes(doc)
	if len(s) < 5 {
		return false
	}
	if s[0] == '{' && bytes.IndexByte(s, ':') != 1 && bytes.IndexByte(s, '"') != 1 {
		// Short-hand GraphQL query "{ user(id: ...) { name } }" (not JSON `{"key":...}`)
		j := 1
		for j < len(s) && s[j] <= ' ' {
			j++
		}
		if j < len(s) && ((s[j] >= 'a' && s[j] <= 'z') || (s[j] >= 'A' && s[j] <= 'Z') || s[j] == '_') {
			return true
		}
	}
	for _, kw := range [...]string{"query", "mutation", "subscription", "fragment"} {
		if httpHasPrefixFold(s, kw) && len(s) > len(kw) {
			next := s[len(kw)]
			if next <= ' ' || next == '{' || next == '(' || next == '@' {
				return bytes.IndexByte(s, '{') > 0
			}
		}
	}
	return false
}

// dissectGraphQLDocument tokenizes a GraphQL document, extracting inline string/block-string
// argument literals as isolated scalar regions and recording GraphQL protocol abuse flags.
func (pb *httpParamBatch) dissectGraphQLDocument(doc []byte, isJSONEscaped bool, limit int) int {
	src := doc
	if isJSONEscaped && bytes.IndexByte(doc, '\\') >= 0 {
		if unesc, _ := unescapeJSONRawSlice(doc, pb, 32768); len(unesc) > 0 {
			src = unesc
		}
	}
	var flags HTTPGraphQLFlags
	depth, maxDepth := 0, 0
	parenDepth := 0
	aliases := 0
	// Count repeated calls to the same resolver in one selection set.
	// Independent fields from a large UI query are not amplification.
	var calls [16]struct {
		field []byte
		count int
		scope int
	}
	var scopes [16]int
	var pathFields [32][]byte
	cycleHits := 0
	aliasTarget := false
	directives := 0
	added := 0

	var lastIdent []byte
	var argName []byte
	afterColon := false
	inMutation := false

	i := 0
	n := len(src)
	for i < n {
		c := src[i]
		if c <= ' ' || c == ',' {
			i++
			continue
		}
		if c == '#' {
			nl := bytes.IndexByte(src[i:], '\n')
			if nl < 0 {
				break
			}
			i += nl + 1
			continue
		}
		switch c {
		case '{':
			if depth > 0 && depth < len(pathFields) && len(lastIdent) > 0 {
				pathFields[depth] = lastIdent
				for anc := 1; anc < depth; anc++ {
					if bytes.Equal(pathFields[anc], lastIdent) {
						cycleHits++
						break
					}
				}
			}
			depth++
			if depth < len(pathFields) {
				pathFields[depth] = nil
			}
			if depth < len(scopes) {
				scopes[depth] = i + 1
			}
			if depth > maxDepth {
				maxDepth = depth
			}
			afterColon = false
			i++
		case '}':
			if depth > 0 {
				if depth < len(pathFields) {
					pathFields[depth] = nil
				}
				if depth < len(scopes) && aliases != 0 {
					for k := range calls {
						if calls[k].scope == scopes[depth] {
							calls[k].scope, calls[k].count = 0, 0
						}
					}
				}
				depth--
			}
			afterColon = false
			i++
		case '(':
			parenDepth++
			afterColon = false
			i++
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
			argName = nil
			afterColon = false
			i++
		case ':':
			if parenDepth > 0 {
				argName = lastIdent
				afterColon = true
			} else if depth > 0 && len(lastIdent) > 0 {
				// Selection-set alias: `aliasName: fieldName`
				aliases++
				aliasTarget = true
			}
			i++
		case '@':
			directives++
			i++
		case '"':
			// Block string """...""" or regular string "..."
			if i+6 <= n && src[i+1] == '"' && src[i+2] == '"' {
				endB := bytes.Index(src[i+3:], []byte(`"""`))
				var lit []byte
				if endB < 0 {
					lit = src[i+3:]
					i = n
				} else {
					lit = src[i+3 : i+3+endB]
					i += 3 + endB + 3
				}
				if len(lit) > 0 && added < limit {
					name := "gql@arg"
					if len(argName) > 0 && len(argName) <= 32 {
						name = pb.partName("gql@", pb.fieldString(argName))
					}
					pb.addBytes(LocBody, name, pb.fieldString(lit), lit)
					added++
				}
			} else {
				j := i + 1
				hasEsc := false
				for j < n && src[j] != '"' {
					if src[j] == '\\' && j+1 < n {
						hasEsc = true
						j += 2
						continue
					}
					j++
				}
				lit := src[i+1 : j]
				if j < n {
					i = j + 1
				} else {
					i = n
				}
				if hasEsc {
					if unesc, _ := unescapeJSONRawSlice(lit, pb, 4096); len(unesc) > 0 {
						lit = unesc
					}
				}
				if len(lit) > 0 && added < limit && (afterColon || parenDepth > 0) {
					name := "gql@arg"
					if len(argName) > 0 && len(argName) <= 32 {
						name = pb.partName("gql@", pb.fieldString(argName))
					}
					pb.addBytes(LocBody, name, pb.fieldString(lit), lit)
					added++
				}
			}
			afterColon = false
		default:
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' {
				j := i + 1
				for j < n && ((src[j] >= 'a' && src[j] <= 'z') || (src[j] >= 'A' && src[j] <= 'Z') || (src[j] >= '0' && src[j] <= '9') || src[j] == '_') {
					j++
				}
				ident := src[i:j]
				if depth == 0 && parenDepth == 0 {
					if bytes.Equal(ident, []byte("mutation")) {
						inMutation = true
					} else if bytes.Equal(ident, []byte("query")) || bytes.Equal(ident, []byte("subscription")) {
						inMutation = false
					}
				}
				if aliasTarget && depth > 0 && depth < len(scopes) {
					k := j
					for k < n && src[k] <= ' ' {
						k++
					}
					if k < n && src[k] == '(' {
						for idx := range calls {
							entry := &calls[idx]
							if entry.scope != 0 && (entry.scope != scopes[depth] || !bytes.Equal(ident, entry.field)) {
								continue
							}
							entry.field, entry.scope = ident, scopes[depth]
							entry.count++
							if (depth == 1 && entry.count >= 45) || entry.count >= 250 || (entry.count >= 15 && (inMutation || isSensitiveGraphQLResolver(ident))) {
								flags |= HTTPGraphQLAliasAmplification
							}
							break
						}
					}
				}
				aliasTarget = false
				lastIdent = ident
				if bytes.Equal(ident, []byte("__schema")) || bytes.Equal(ident, []byte("__type")) {
					flags |= HTTPGraphQLIntrospection
				}
				i = j
			} else {
				i++
			}
		}
	}
	if aliases >= 15 {
		flags |= HTTPGraphQLManyAliases
	}
	if directives >= 20 {
		flags |= HTTPGraphQLDirectiveOverload
	}
	if maxDepth > 24 || (maxDepth > 15 && cycleHits >= 2) {
		flags |= HTTPGraphQLDepthExcess
	}
	pb.stats.GraphQLFlags |= flags
	return added
}

var sensitiveResolversTerms = compileTerms(
	"login", "signin", "sign_in", "authenticate", "verifyotp", "verify_otp", "verifycode",
	"checkpassword", "resetpassword", "redeem",
)

func isSensitiveGraphQLResolver(ident []byte) bool {
	return sensitiveResolversTerms.ContainsAny(ident)
}

// isValidProtoSubmessage checks whether a length-delimited Protobuf payload is a
// genuine nested submessage (rather than a UTF-8 text string or arbitrary opaque binary blob).
// Returning false on pure printable UTF-8 text ensures strings like "\nhello" or "check.oastify.com"
// stay whole scalar strings, while real nested messages are walked to isolate UTF-8 fields from binary/varints.
func isValidProtoSubmessage(b []byte) bool {
	// Follow a single opaque child iteratively. Its structure only
	// matters if there is no second field corroborating the envelope.
	// The field walk keeps its own independent depth limit.
	for {
		ok, child := protoShape(b, true)
		if !ok || len(child) == 0 || utf8.Valid(child) {
			return ok
		}
		b = child
	}
}

// A declared top-level message only requires valid framing. The heuristic
// for a nested message also rejects printable scalars and uncommon tags.
// A lone length-delimited child needs one further check by the caller.
func protoShape(b []byte, nested bool) (bool, []byte) {
	if len(b) < 2 || nested && (len(b) > 65536 || isPrintableUTF8Text(b)) {
		return false, nil
	}
	var groups [16]uint32
	depth := 0
	fields := 0
	var child []byte
	rem := b
	for len(rem) > 0 {
		tag, n := readWireVarint(rem)
		num := tag >> 3
		// Real nested Protobuf schemas use practical tag numbers (1..65535); random binary blobs hit huge/0 tags.
		if n == 0 || num == 0 || num > 1<<29-1 || nested && num > 65535 {
			return false, nil
		}
		rem = rem[n:]
		switch tag & 7 {
		case 0: // VARINT
			_, vn := readWireVarint(rem)
			if vn == 0 {
				return false, nil
			}
			rem = rem[vn:]
			fields++
		case 1: // I64
			if len(rem) < 8 {
				return false, nil
			}
			rem = rem[8:]
			fields++
		case 2: // LEN
			size, cn := readWireVarint(rem)
			if cn == 0 || size > uint64(len(rem)-cn) {
				return false, nil
			}
			rem = rem[cn:]
			sub := rem[:int(size)]
			rem = rem[int(size):]
			fields++
			child = sub
		case 3: // SGROUP
			if depth == len(groups) {
				return false, nil
			}
			groups[depth] = uint32(num)
			depth++
		case 4: // EGROUP
			if depth == 0 || groups[depth-1] != uint32(num) {
				return false, nil
			}
			depth--
		case 5: // I32
			if len(rem) < 4 {
				return false, nil
			}
			rem = rem[4:]
			fields++
		default:
			return false, nil
		}
	}
	if depth != 0 || fields == 0 {
		return false, nil
	}
	if nested && fields == 1 {
		if len(child) > 0 {
			return true, child
		}
		// Without a schema a single numeric field offers little framing
		// evidence. Require an exact canonical scalar, and retain anything
		// that could contain text as an ordinary scanned byte field.
		tag, n := readWireVarint(b)
		if tag>>3 > 2047 || n == 0 || n > 1 && b[n-1] == 0 || hasProtoASCIIExploitPunct(b) {
			return false, nil
		}
		switch tag & 7 {
		case 0:
			_, size := readWireVarint(b[n:])
			return n+size == len(b) && (size == 1 || b[len(b)-1] != 0), nil
		case 1, 5:
			data := b[n:]
			if len(data) != 4 && len(data) != 8 {
				return false, nil
			}
			if utf8.Valid(data) {
				for _, c := range data {
					if c >= ' ' {
						return false, nil
					}
				}
			}
			return !hasSentinelAttackAnchor(data, nil), nil
		}
		return false, nil
	}
	return true, nil
}

func hasProtoASCIIExploitPunct(b []byte) bool {
	hasNUL := false
	hasAlpha := false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c == 0 {
			hasNUL = true
			continue
		}
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			hasAlpha = true
		}
		switch c {
		case '\'', '"', '<', '>', ';', '|', '`', '$', '{', '}', '(', ')', '/', '\\', '=', '%':
			return true
		}
	}
	return hasNUL && hasAlpha
}

func isPrintableUTF8Text(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c < 0x20 && c != '\t' && c != '\n' && c != '\r' || c == 0x7f {
			return false
		}
	}
	return true
}

// isInertBinaryProtoBlob identifies non-UTF8 opaque binary blobs in nested Protobuf messages
// (e.g., 16-byte binary UUIDs, 32-byte SHA-256 digests, cryptographic nonces) that contain
// zero ASCII exploit syntax or serialization magic headers, preventing binary control-byte false REVIEWs.
func isInertBinaryProtoBlob(b []byte) bool {
	if len(b) == 0 || utf8.Valid(b) {
		return false
	}
	// Never skip Java Serialization magic (0xAC 0xED 0x00 0x05), Gzip (0x1F 0x8B), Zlib (0x78),
	// Pickle v1-v5 (0x80 0x01..0x05), Ruby Marshal (0x04 0x08), or Phar/PHP tags!
	if len(b) >= 4 && b[0] == 0xac && b[1] == 0xed && b[2] == 0x00 && b[3] == 0x05 {
		return false
	}
	if hasGzipHeader(b) || hasZlibHeader(b) {
		return false
	}
	if len(b) >= 2 && ((b[0] == 0x80 && b[1] >= 1 && b[1] <= 5) || (b[0] == 0x04 && b[1] == 0x08)) {
		return false
	}
	// Only treat compact binary blobs (<= 64 bytes, e.g. UUID/hash/key) without ASCII exploit sequences as inert.
	if len(b) > 64 {
		return false
	}
	return !hasSentinelAttackAnchor(b, nil)
}

// sweepOmittedSentinel performs a zero-allocation fast sweep over fields rejected by MaxBytes/MaxRegions
// to screen the otherwise unexamined tail without claiming full semantic coverage.
func (b *httpParamBatch) sweepOmittedSentinel(raw []byte) {
	remBudget := maxAntiPaddingSentinelBytes - b.stats.OmittedSentinelBytes
	if remBudget <= 0 {
		b.stats.SentinelCapped = true
		return
	}
	if len(raw) > remBudget {
		b.stats.SentinelCapped = true
		raw = raw[:remBudget]
	}
	b.stats.OmittedSentinelBytes += len(raw)
	if hasSentinelAttackAnchor(raw, &b.stats) {
		b.stats.PaddingBypassHits++
	}
}

var sentinelSecondLUT = func() (p [256]uint64) {
	set := func(c0 byte, c1s ...byte) {
		for _, c1 := range c1s {
			p[c0] |= uint64(1) << (c1 & 63)
		}
	}
	set('<', '?', '%', '!', 's', 'S', 'i', 'I')
	set('$', '{', '(')
	set('{', '{')
	set('"', '@', '$', '_')
	p['\''] = ^uint64(0)
	p[';'] = ^uint64(0)
	p['|'] = ^uint64(0)
	p['`'] = ^uint64(0)
	set('u', 'n', 'N')
	set('U', 'n', 'N')
	set('j', 'a', 'A')
	set('J', 'a', 'A')
	set('g', 'A', 'o', 'O')
	set('r', 'O')
	set('H', '4')
	set('O', ':')
	set('1', '6')
	set('.', '.')
	set('%', '2', '3', '0', '7')
	return
}()

// The window guards use punctuation [32,64) and folded ASCII [96,128).
// Store the two disjoint alphabets in the low and high halves. Control
// and non-ASCII bytes cannot provide any of the required letters or marks.
var sentinelWindowClass = func() (lut [256]uint64) {
	for c := 32; c < 64; c++ {
		lut[c] = uint64(1) << (c - 32)
	}
	for c := 64; c < 128; c++ {
		lut[c] = uint64(1) << ((c | 32) - 64)
	}
	return
}()

func sentinelWindowFlags(win []byte) (punctuation, folded uint64) {
	var mask uint64
	for len(win) >= 8 {
		mask |= sentinelWindowClass[win[0]] | sentinelWindowClass[win[1]] |
			sentinelWindowClass[win[2]] | sentinelWindowClass[win[3]] |
			sentinelWindowClass[win[4]] | sentinelWindowClass[win[5]] |
			sentinelWindowClass[win[6]] | sentinelWindowClass[win[7]]
		win = win[8:]
	}
	for _, b := range win {
		mask |= sentinelWindowClass[b]
	}
	return mask << 32, mask & 0xffffffff00000000
}

var sentinelPairs = asciispan.NewPairs(&sentinelSecondLUT)

func sentinelPair(b []byte) uint8 {
	return uint8(sentinelSecondLUT[b[0]]>>(b[1]&63)) & 1
}

// The ninth byte supplies lookahead for the last start. Each set bit
// schedules one local check, in byte order against the shared decode budget.
func sentinelBlock(b []byte) uint8 {
	_ = b[8]
	return sentinelPair(b) | sentinelPair(b[1:])<<1 | sentinelPair(b[2:])<<2 | sentinelPair(b[3:])<<3 |
		sentinelPair(b[4:])<<4 | sentinelPair(b[5:])<<5 | sentinelPair(b[6:])<<6 | sentinelPair(b[7:])<<7
}

var (
	sentinelEntityTerms     = compileTerms(" system ", " public ", "<!entity %")
	sentinelMacroTerms      = compileTerms("runtime", "processbuilder", "jndi:", "ifs")
	sentinelCommandTerms    = compileTerms("whoami", "curl ", "wget ", "/bin/", "cat ", "|rev", "| rev", "base64")
	sentinelTemplateTerms   = compileTerms("__class__", "__globals__", "__builtins__", "cycler", "lipsum", "freemarker", "getruntime")
	sentinelProjectionTerms = compileTerms(
		" union select ", " union all select ", " or 1=1", " and 1=1", "sleep(", "waitfor ",
		"benchmark(", "extractvalue(",
	)
	sentinelJoinTerms      = compileTerms(" union ", " select ")
	sentinelFileTerms      = compileTerms("/etc/passwd", "/bin/sh", "/bin/bash", "whoami", "cmd.exe", "powershell", "xp_cmdshell")
	sentinelEventTerms     = compileTerms("alert(", "eval(", "document.", "fetch(", "prompt(", "confirm(")
	sentinelQuotedSQLTerms = compileTerms("%27%20union", "%27+union", "%2e%2e%2f%2e%2e%2f")
	sentinelURITerms       = compileTerms(
		"alert(", "alert%28", "document.cookie", "document.domain", "eval(", "eval%28", "fetch(",
		"prompt(", "confirm(", "onerror=",
	)
	sentinelEncodedTerms      = compileTerms("%3c", "%3b", "%27", "%24", "%7c")
	sentinelDecodedQueryTerms = compileTerms(" union select ", " union all select ", " or 1=1", " and 1=1", "sleep(", "waitfor ")
	sentinelDecodedArgsTerms  = compileTerms("whoami", "curl ", "wget ", "/bin/", "cat ", "|rev", "| rev", "base64")
)

// hasSentinelAttackAnchor checks local syntax around candidate markers.
// An opaque binary field is retained on any candidate. Promoting an
// omitted value to an attack requires a local, actionable combination.
func hasSentinelAttackAnchor(raw []byte, stats *HTTPScanStats) bool {
	confirm := stats != nil
	if len(raw) < 4 {
		return false
	}
	// Check binary deserialization magic first
	if raw[0] == 0xac && raw[1] == 0xed && raw[2] == 0x00 && raw[3] == 0x05 {
		return true
	}
	if raw[0] == 0x80 && raw[1] >= 1 && raw[1] <= 5 && (bytes.IndexByte(raw, 'R') > 0 || bytes.IndexByte(raw, 0x93) > 0 || bytes.IndexByte(raw, 0x81) > 0) {
		return true
	}

	limit := len(raw) - 3
	var pending uint32
	var start int
	for base := 0; ; {
		if pending == 0 && sentinelPairs != nil && limit-base >= 64 {
			n, mask := sentinelPairs.Scan(raw[base : limit+1])
			base += n
			start, pending = base-32, mask
		}
		for pending == 0 && limit-base >= 8 {
			pending = uint32(sentinelBlock(raw[base:]))
			start = base
			base += 8
		}
		var i int
		if pending != 0 {
			i = start + bits.TrailingZeros32(pending)
			pending &= pending - 1
		} else {
			if base >= limit {
				break
			}
			i = base
			base++
			if sentinelPair(raw[i:]) == 0 {
				continue
			}
		}
		c0 := raw[i]
		switch c0 {
		case '<':
			c1 := raw[i+1] | 0x20
			if c1 != '?' && c1 != '%' && c1 != '!' && c1 != 's' && c1 != 'i' {
				continue
			}
			rem := raw[i:]
			if httpHasPrefixFold(rem, "<?php") || httpHasPrefixFold(rem, "<%=") {
				return true
			}
			if httpHasPrefixFold(rem, "<!entity") || httpHasPrefixFold(rem, "<!doctype") {
				if !confirm || sentinelEntityTerms.ContainsAny(rem[:min(len(rem), 256)]) {
					return true
				}
			}
			if httpHasPrefixFold(rem, "<script") || httpHasPrefixFold(rem, "<svg") || httpHasPrefixFold(rem, "<img") || httpHasPrefixFold(rem, "<iframe") {
				win := rem[:min(len(rem), 256)]
				if !confirm || activeTailTag(win) {
					return true
				}
			}
		case '$':
			if raw[i+1] != '{' && raw[i+1] != '(' {
				continue
			}
			rem := raw[i:]
			if bytes.HasPrefix(rem, []byte("${jndi:")) ||
				(raw[i+1] == '{' && sentinelMacroTerms.ContainsAny(rem[:min(len(rem), 96)])) ||
				(raw[i+1] == '(' && sentinelCommandTerms.ContainsAny(rem[:min(len(rem), 96)])) {
				return true
			}
		case '{':
			if raw[i+1] == '{' {
				win := raw[i:min(len(raw), i+96)]
				if bytes.IndexByte(win, '_') >= 0 || bytes.IndexByte(win, 'c') >= 0 || bytes.IndexByte(win, 'l') >= 0 ||
					bytes.IndexByte(win, 'f') >= 0 || bytes.IndexByte(win, 'g') >= 0 || bytes.IndexByte(win, 'C') >= 0 ||
					bytes.IndexByte(win, 'L') >= 0 || bytes.IndexByte(win, 'F') >= 0 || bytes.IndexByte(win, 'G') >= 0 {
					if sentinelTemplateTerms.ContainsAny(win) {
						return true
					}
				}
			}
		case '"':
			c1 := raw[i+1]
			if c1 != '@' && c1 != '$' && c1 != '_' {
				continue
			}
			rem := raw[i:]
			if httpHasPrefixFold(rem, "\"@type\"") || httpHasPrefixFold(rem, "\"$type\"") ||
				httpHasPrefixFold(rem, "\"$where\"") || httpHasPrefixFold(rem, "\"__proto__\"") {
				if !confirm || httpHasPrefixFold(rem, "\"$where\"") || httpHasPrefixFold(rem, "\"__proto__\"") {
					return true
				}
				if _, _, dangerous := matchTextualDeserializationView(rem[:min(len(rem), 512)]); dangerous {
					return true
				}
			}
		case '\'':
			win := raw[i:min(len(raw), i+64)]
			wm0, wm1 := sentinelWindowFlags(win)
			const (
				bSp   = uint64(1) << ' '
				bLP   = uint64(1) << '('
				b1Eq  = (uint64(1) << '1') | (uint64(1) << '=')
				mUni  = (uint64(1) << ('u' - 64)) | (uint64(1) << ('n' - 64)) | (uint64(1) << ('i' - 64)) | (uint64(1) << ('o' - 64))
				mSel  = (uint64(1) << ('s' - 64)) | (uint64(1) << ('e' - 64)) | (uint64(1) << ('l' - 64)) | (uint64(1) << ('c' - 64)) | (uint64(1) << ('t' - 64))
				mWait = (uint64(1) << ('w' - 64)) | (uint64(1) << ('a' - 64)) | (uint64(1) << ('i' - 64)) | (uint64(1) << ('t' - 64)) | (uint64(1) << ('f' - 64)) | (uint64(1) << ('r' - 64))
				mSlp  = (uint64(1) << ('s' - 64)) | (uint64(1) << ('l' - 64)) | (uint64(1) << ('e' - 64)) | (uint64(1) << ('p' - 64))
				mBmk  = (uint64(1) << ('b' - 64)) | (uint64(1) << ('e' - 64)) | (uint64(1) << ('n' - 64)) | (uint64(1) << ('c' - 64)) | (uint64(1) << ('h' - 64)) | (uint64(1) << ('k' - 64))
				mExtV = (uint64(1) << ('e' - 64)) | (uint64(1) << ('x' - 64)) | (uint64(1) << ('t' - 64)) | (uint64(1) << ('r' - 64)) | (uint64(1) << ('v' - 64)) | (uint64(1) << ('l' - 64))
			)
			hasSpaceKw := wm0&bSp != 0 && ((wm0&b1Eq) == b1Eq || (wm1&mUni) == mUni || (wm1&mWait) == mWait || (!confirm && (wm1&mSel) == mSel))
			hasParenKw := wm0&bLP != 0 && ((wm1&mSlp) == mSlp || (wm1&mBmk) == mBmk || (wm1&mExtV) == mExtV)
			if !hasSpaceKw && !hasParenKw {
				continue
			}
			if sentinelProjectionTerms.ContainsAny(win) ||
				(!confirm && sentinelJoinTerms.ContainsAny(win)) {
				return true
			}
		case ';', '|', '`':
			win := raw[i:min(len(raw), i+48)]
			wm0, wm1 := sentinelWindowFlags(win)
			const (
				bSlash = uint64(1) << '/'
				bDot   = uint64(1) << '.'
				mEtcPw = (uint64(1) << ('e' - 64)) | (uint64(1) << ('t' - 64)) | (uint64(1) << ('c' - 64)) | (uint64(1) << ('p' - 64)) | (uint64(1) << ('s' - 64)) | (uint64(1) << ('w' - 64)) | (uint64(1) << ('d' - 64))
				mBinSh = (uint64(1) << ('b' - 64)) | (uint64(1) << ('i' - 64)) | (uint64(1) << ('n' - 64)) | (uint64(1) << ('s' - 64)) | (uint64(1) << ('h' - 64))
				mWho   = (uint64(1) << ('w' - 64)) | (uint64(1) << ('h' - 64)) | (uint64(1) << ('o' - 64)) | (uint64(1) << ('a' - 64)) | (uint64(1) << ('m' - 64)) | (uint64(1) << ('i' - 64))
				mCmd   = (uint64(1) << ('c' - 64)) | (uint64(1) << ('m' - 64)) | (uint64(1) << ('d' - 64)) | (uint64(1) << ('e' - 64)) | (uint64(1) << ('x' - 64))
				mPwsh  = (uint64(1) << ('p' - 64)) | (uint64(1) << ('o' - 64)) | (uint64(1) << ('w' - 64)) | (uint64(1) << ('e' - 64)) | (uint64(1) << ('r' - 64)) | (uint64(1) << ('s' - 64)) | (uint64(1) << ('h' - 64)) | (uint64(1) << ('l' - 64))
				mXpCmd = (uint64(1) << ('_' - 64)) | (uint64(1) << ('x' - 64)) | (uint64(1) << ('p' - 64)) | (uint64(1) << ('c' - 64)) | (uint64(1) << ('m' - 64)) | (uint64(1) << ('d' - 64)) | (uint64(1) << ('s' - 64)) | (uint64(1) << ('h' - 64)) | (uint64(1) << ('l' - 64))
			)
			if !(wm0&bSlash != 0 && ((wm1&mEtcPw) == mEtcPw || (wm1&mBinSh) == mBinSh)) &&
				(wm1&mWho) != mWho && !(wm0&bDot != 0 && (wm1&mCmd) == mCmd) &&
				(wm1&mPwsh) != mPwsh && (wm1&mXpCmd) != mXpCmd {
				continue
			}
			if sentinelFileTerms.ContainsAny(win) {
				return true
			}
		case 'u', 'U':
			if (raw[i+1]|0x20) == 'n' && (raw[i+2]|0x20) == 'i' {
				rem := raw[i:]
				if httpHasPrefixFold(rem, "union select ") || httpHasPrefixFold(rem, "union all select ") || httpHasPrefixFold(rem, "union/*") {
					return true
				}
			}
		case 'j', 'J':
			if (raw[i+1]|0x20) == 'a' && (raw[i+2]|0x20) == 'v' {
				if httpHasPrefixFold(raw[i:], "javascript:") && (!confirm || sentinelEventTerms.ContainsAny(raw[i:min(len(raw), i+96)])) {
					return true
				}
			}
		case 'g':
			if raw[i+1] == 'A' && raw[i+2] == 'S' {
				if bytes.HasPrefix(raw[i:], []byte("gASV")) && (!confirm || tailSerializedThreat(raw[i:], stats)) {
					return true
				}
			} else if (raw[i+1]|0x20) == 'o' && (raw[i+2]|0x20) == 'p' {
				if httpHasPrefixFold(raw[i:], "gopher://") {
					return true
				}
			}
		case 'r':
			if raw[i+1] == 'O' && raw[i+2] == '0' && bytes.HasPrefix(raw[i:], []byte("rO0AB")) {
				return true
			}
		case 'H':
			// Base64 of gzip (1f 8b 08 00 -> H4sIA)
			if raw[i+1] == '4' && raw[i+2] == 's' && bytes.HasPrefix(raw[i:], []byte("H4sIA")) && (!confirm || tailSerializedThreat(raw[i:], stats)) {
				return true
			}
		case 'O':
			// PHP serialized object O:N:"ClassName":
			if raw[i+1] == ':' && i+8 < len(raw) && (raw[i+2] >= '1' && raw[i+2] <= '9' || raw[i+2] == '+') {
				if q := bytes.IndexByte(raw[i+2:min(len(raw), i+8)], ':'); q > 0 && i+2+q+1 < len(raw) && raw[i+2+q+1] == '"' {
					return true
				}
			}
		case '1':
			if raw[i+1] == '6' && raw[i+2] == '9' && raw[i+3] == '.' && bytes.HasPrefix(raw[i:], []byte("169.254.169.254")) {
				return true
			}
		case '.':
			if raw[i+1] == '.' && (raw[i+2] == '/' || raw[i+2] == '\\') &&
				(bytes.HasPrefix(raw[i:], []byte("../../")) || bytes.HasPrefix(raw[i:], []byte("..\\..\\"))) {
				return true
			}
		case '%':
			if raw[i+1] == '2' || raw[i+1] == '3' || raw[i+1] == '0' || raw[i+1] == '7' {
				rem := raw[i:min(len(raw), i+64)]
				if sentinelQuotedSQLTerms.ContainsAny(rem) {
					return true
				}
				if containsMIMEFoldASCII(rem, "%3cscript") {
					if !confirm || sentinelURITerms.ContainsAny(raw[i:min(len(raw), i+256)]) {
						return true
					}
				}
				if sentinelEncodedTerms.ContainsAny(rem[:min(len(rem), 6)]) {
					var decWin [256]byte
					win := raw[i:min(len(raw), i+384)]
					dn := urlDecodeSentinelWindow(win, decWin[:])
					if dn >= 8 {
						dec := decWin[:dn]
						if activeTailTag(dec) ||
							(bytes.IndexByte(dec, '\'') >= 0 && sentinelDecodedQueryTerms.ContainsAny(dec)) ||
							(bytes.Contains(dec, []byte("$(")) && sentinelDecodedArgsTerms.ContainsAny(dec)) {
							return true
						}
					}
				}
				if bytes.HasPrefix(rem, []byte("%00")) {
					if !confirm || (i > 0 && (raw[i-1] == '.' || raw[i-1] == '/' || raw[i-1] == '\\')) ||
						(i >= 3 && raw[i-3] == '%' && (httpHasPrefixFold(raw[i-3:], "%2f") || httpHasPrefixFold(raw[i-3:], "%5c") || httpHasPrefixFold(raw[i-3:], "%2e"))) {
						return true
					}
				}
			}
		}
	}
	return false
}

func urlDecodeSentinelWindow(src, dst []byte) int {
	n := 0
	for i := 0; i < len(src) && n < len(dst); i++ {
		if src[i] == '%' && i+2 < len(src) {
			hi, ok1 := hexNibble(src[i+1])
			lo, ok2 := hexNibble(src[i+2])
			if ok1 && ok2 {
				dst[n] = (hi << 4) | lo
				n++
				i += 2
				continue
			}
		} else if src[i] == '+' {
			dst[n] = ' '
			n++
			continue
		}
		dst[n] = src[i]
		n++
	}
	return n
}

const (
	eventTagTailAttribute = iota
	eventTagTailBody
)

var eventTagTerms = compileTermGroups([][]string{
	eventTagTailAttribute: {"onerror=", "onload=", "onfocus=", "javascript:", "srcdoc="},
	eventTagTailBody: {
		"alert(", "document.", "eval(", "fetch(", "prompt(", "confirm(", "location=", "window.",
		"srcdoc=",
	},
})

var tailCodeCallsTerms = compileTerms("alert(", "document.cookie", "eval(", "fetch(", "prompt(", "confirm(")

// A tag, a standalone event name, or JS text later in a full
// document is not an executable attribute on the tag being inspected.
func activeTailTag(win []byte) bool {
	tag, body, closed := bytes.Cut(win, []byte(">"))
	events := eventTagTerms.read(tag)
	if events.has(eventTagTailAttribute) &&
		events.has(eventTagTailBody) {
		return true
	}
	if closed && httpHasPrefixFold(tag, "<script") {
		code, _, _ := bytes.Cut(body, []byte("<"))
		return tailCodeCallsTerms.ContainsAny(code)
	}
	return false
}

func tailSerializedThreat(raw []byte, stats *HTTPScanStats) bool {
	// Bound attempted decodes per request, including across omitted fields.
	if stats.SentinelDecodes >= 32 {
		stats.SentinelCapped = true
		return false
	}
	stats.SentinelDecodes++
	_, _, threat := peelCleanBase64Deser(raw[:min(len(raw), 5464)])
	return threat
}

// nestedProtoWalker walks nested Protobuf submessages emitting dotted field paths (grpc.1.2).
func (pb *httpParamBatch) scanProtoSubtree(b []byte, prefix []byte, treeDepth int) {
	var groups [32]uint32
	groupDepth := 0
	for len(b) > 0 {
		field := b
		tag, n := readWireVarint(b)
		num := tag >> 3
		if n == 0 || num == 0 || num > 1<<29-1 {
			pb.rpcFragment(field)
			return
		}
		b = b[n:]
		switch tag & 7 {
		case 0:
			_, n = readWireVarint(b)
			if n == 0 {
				pb.rpcFragment(field)
				return
			}
		case 1:
			n = 8
		case 2:
			size, count := readWireVarint(b)
			if count == 0 || size > math.MaxInt32 || size > uint64(len(b)-count) {
				pb.rpcFragment(field)
				return
			}
			b = b[count:]
			n = int(size)
			if n > 0 {
				sub := b[:n]
				if treeDepth < 8 && isValidProtoSubmessage(sub) {
					var nextPrefix [48]byte
					p := append(nextPrefix[:0], prefix...)
					p = append(p, '.')
					p = strconv.AppendUint(p, num, 10)
					pb.scanProtoSubtree(sub, p, treeDepth+1)
				} else if treeDepth > 0 && isInertBinaryProtoBlob(sub) {
					// Inside a verified submessage, skip pure non-UTF8 compact binary blobs
					// (e.g., 16B UUID / 32B hash with no attack/magic bytes) so binary control
					// bytes don't pollute sibling text fields into false REVIEW.
					pb.stats.ProtoSkippedBinaryBlobs++
				} else if !pb.skipRegion(LocBody, n) {
					nameBuf := pb.allocScratch(len(prefix) + 12)[:0]
					nameBuf = append(nameBuf, prefix...)
					nameBuf = append(nameBuf, '.')
					nameBuf = strconv.AppendUint(nameBuf, num, 10)
					pb.current.rpcField = true
					pb.addBytes(LocBody, pb.fieldString(nameBuf), pb.fieldString(sub), sub)
					pb.current.rpcField = false
				} else {
					pb.sweepOmittedSentinel(sub)
				}
			}
		case 3:
			if groupDepth == len(groups) {
				pb.rpcFragment(field)
				return
			}
			groups[groupDepth] = uint32(num)
			groupDepth++
			continue
		case 4:
			if groupDepth == 0 || groups[groupDepth-1] != uint32(num) {
				pb.rpcFragment(field)
				return
			}
			groupDepth--
			continue
		case 5:
			n = 4
		default:
			pb.rpcFragment(field)
			return
		}
		if n > len(b) {
			pb.rpcFragment(field)
			return
		}
		b = b[n:]
	}
	if groupDepth != 0 {
		pb.stats.mark(HTTPRPCFraming)
	}
}

// tryUnwrapFramedInRawProto detects a 5-byte gRPC envelope (0x00 + uint32 BigEndian length)
// accidentally transmitted under unframed application/protobuf or application/x-protobuf.
// Marks HTTPRPCFraming to preserve strict framing honesty while extracting inner Protobuf fields!
func (pb *httpParamBatch) tryUnwrapFramedInRawProto(b []byte) bool {
	if len(b) < 7 || b[0] != 0 {
		return false
	}
	size := binary.BigEndian.Uint32(b[1:5])
	if size < 2 || uint64(size) != uint64(len(b)-5) {
		return false
	}
	inner := b[5:]
	// Verify first tag of inner message is valid before unwrapping
	tag, n := readWireVarint(inner)
	if n == 0 || tag>>3 == 0 || tag>>3 > 65535 {
		return false
	}
	pb.stats.mark(HTTPRPCFraming)
	var prefix = [4]byte{'g', 'r', 'p', 'c'}
	pb.scanProtoSubtree(inner, prefix[:], 0)
	return true
}
