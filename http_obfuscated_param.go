//go:build minirehs_regions

package secvec

import "bytes"

var nonB64Mask0, nonB64Mask1 = func() (uint64, uint64) {
	var m0, m1 uint64 = ^uint64(0), ^uint64(0)
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=-_"
	for i := 0; i < len(alpha); i++ {
		c := alpha[i]
		if c < 64 {
			m0 &^= uint64(1) << c
		} else {
			m1 &^= uint64(1) << (c - 64)
		}
	}
	return m0, m1
}()

func maskHas(m *[4]uint64, c byte) bool {
	return m[c>>6]&(uint64(1)<<(c&63)) != 0
}

func isPureBase64Mask(m *[4]uint64) bool {
	return (m[2]|m[3]) == 0 && (m[0]&nonB64Mask0) == 0 && (m[1]&nonB64Mask1) == 0
}

const (
	jsMarkupMask0 = (uint64(1) << 0) | (uint64(1) << '&') | (uint64(1) << '(') | (uint64(1) << '<') | (uint64(1) << '=')
	jsMarkupMask1 = (uint64(1) << ('[' - 64))
	directMask0   = (uint64(1) << '!') | (uint64(1) << '$') | (uint64(1) << '%') | (uint64(1) << '&') | (uint64(1) << '\'') |
		(uint64(1) << '(') | (uint64(1) << '*') | (uint64(1) << '-') | (uint64(1) << '.') | (uint64(1) << '/') |
		(uint64(1) << ':') | (uint64(1) << ';')
	directMask1 = (uint64(1) << ('@' - 64)) | (uint64(1) << ('[' - 64)) | (uint64(1) << ('_' - 64)) |
		(uint64(1) << ('`' - 64)) | (uint64(1) << ('{' - 64)) | (uint64(1) << ('|' - 64))
	peeledTriggerMask0 = (uint64(1) << 0) | (uint64(1) << '\n') | (uint64(1) << '!') | (uint64(1) << '"') |
		(uint64(1) << '#') | (uint64(1) << '$') | (uint64(1) << '%') | (uint64(1) << '&') |
		(uint64(1) << '\'') | (uint64(1) << '(') | (uint64(1) << '*') | (uint64(1) << '-') |
		(uint64(1) << '/') | (uint64(1) << ':') | (uint64(1) << ';') | (uint64(1) << '<') | (uint64(1) << '=')
	peeledTriggerMask1 = (uint64(1) << ('@' - 64)) | (uint64(1) << ('[' - 64)) | (uint64(1) << ('\\' - 64)) |
		(uint64(1) << ('_' - 64)) | (uint64(1) << ('`' - 64)) | (uint64(1) << ('{' - 64)) | (uint64(1) << ('|' - 64))
)

// decodeBase64NoAlloc decodes standard or URL-safe Base64 (with or without '=' padding)
// directly into dst without escaping dst or src to the heap.
func decodeBase64NoAlloc(dst, src []byte) (int, bool) {
	n := len(src)
	for n > 0 && src[n-1] == '=' {
		n--
	}
	if n < 11 || n%4 == 1 {
		return 0, false
	}
	di := 0
	si := 0
	for si+4 <= n {
		v0, v1, v2, v3 := httpBase64Index[src[si]], httpBase64Index[src[si+1]], httpBase64Index[src[si+2]], httpBase64Index[src[si+3]]
		if (v0|v1|v2|v3)&0xc0 != 0 || di+3 > len(dst) {
			return 0, false
		}
		dst[di] = (v0 << 2) | (v1 >> 4)
		dst[di+1] = (v1 << 4) | (v2 >> 2)
		dst[di+2] = (v2 << 6) | v3
		di += 3
		si += 4
	}
	rem := n - si
	if rem == 2 {
		v0, v1 := httpBase64Index[src[si]], httpBase64Index[src[si+1]]
		if (v0|v1)&0xc0 != 0 || di+1 > len(dst) {
			return 0, false
		}
		dst[di] = (v0 << 2) | (v1 >> 4)
		di++
	} else if rem == 3 {
		v0, v1, v2 := httpBase64Index[src[si]], httpBase64Index[src[si+1]], httpBase64Index[src[si+2]]
		if (v0|v1|v2)&0xc0 != 0 || di+2 > len(dst) {
			return 0, false
		}
		dst[di] = (v0 << 2) | (v1 >> 4)
		dst[di+1] = (v1 << 4) | (v2 >> 2)
		di += 2
	}
	return di, true
}

// inspectHTTPObfuscatedParameter performs zero-allocation, bounded deobfuscation and peeling
// on HTTP request parameters when genre suppressors (source code, minified JS, technical docs)
// are inactive. It uses precomputed byte masks for O(1) fast-exit on ordinary parameters and
// outlines cold stack buffers so normal requests incur zero wasted stack zeroing.
func inspectHTTPObfuscatedParameter(rawSlice, normSlice []byte, hasNorm bool, rawMask, viewMask *[4]uint64, f *httpParamRef, meta *httpFieldMeta, v *PVec2x, immediate bool) HTTPBehavior {
	if meta.filename ||
		v[Dim2xSuppressSourceCode] >= .50 || v[Dim2xSuppressMinifiedJS] >= .50 || v[Dim2xSuppressArticleHTML] >= .50 {
		return 0
	}

	// Offensive security scanner User-Agent consistency (maps to ClassReconScanner).
	if f.loc == LocHeader {
		if f.name == "user-agent" {
			uaView := rawSlice
			if hasNorm && len(normSlice) > 0 {
				uaView = normSlice
			}
			if len(uaView) > 0 && len(uaView) <= 1024 && isOffensiveScannerUA(uaView, viewMask, v) {
				return HTTPBehaviorSystemPath
			}
		}
		return 0
	}

	// Large-field tail defense for padded payloads (4KB-128KB+ non-omitted fields).
	if len(rawSlice) > 4096 && (f.loc == LocBody || f.loc == LocQuery) {
		return inspectLargeFieldTailsCold(rawSlice, normSlice, hasNorm)
	}

	if meta.truncated {
		return 0
	}
	view := rawSlice
	if hasNorm && len(normSlice) > 0 {
		view = normSlice
	}
	if len(view) == 0 || len(view) > 6144 {
		return 0
	}

	// 1. URL path CRLF header splitting, obfuscated JS markup, and Base64-encoded path segments.
	if f.loc == LocPath {
		if maskHas(viewMask, '\r') && maskHas(viewMask, '\n') && maskHas(viewMask, ':') {
			if hasCRLFHeaderSplit(view) && !isProxyTraceTranscript(rawSlice, view) {
				return HTTPBehaviorSmuggling
			}
		}
		if immediate && ((viewMask[0]&jsMarkupMask0 != 0) || (viewMask[1]&jsMarkupMask1 != 0)) &&
			(maskHas(viewMask, '<') || maskHas(viewMask, '[') || maskHas(viewMask, '&')) {
			if beh := matchObfuscatedJSMarkupMasked(view, viewMask); beh != 0 {
				return beh
			}
		}
		if maskHas(rawMask, '/') || isPureBase64Mask(rawMask) || maskHas(rawMask, '%') {
			if beh := peelURLPathBase64(rawSlice); beh != 0 {
				return beh
			}
		}
		return 0
	}

	// 2. Suspicious multipart/body field names (e.g. Content-Disposition: form-data; name="/static/img/../../etc/passwd").
	if f.loc == LocBody && meta.component == httpNameOnly {
		if beh := matchDirectParameterExploitMasked(view, viewMask); beh != 0 {
			return beh
		}
		if beh := matchPeeledHighCertaintyExploit(view); beh != 0 {
			return beh
		}
		return 0
	}

	// 3. Obfuscated JS global bracket calls, JSFuck, HTML entity/NUL evasions, and active markup.
	if immediate && (f.loc == LocQuery || f.loc == LocBody || f.loc == LocCookie) &&
		((viewMask[0]&jsMarkupMask0 != 0) || (viewMask[1]&jsMarkupMask1 != 0)) {
		if beh := matchObfuscatedJSMarkupMasked(view, viewMask); beh != 0 {
			return beh
		}
	}

	// 4. Query & Body parameter chains and multi-layer \u00HH / %XX / Base64 scalar peeling.
	if f.loc == LocQuery || f.loc == LocBody {
		if immediate && ((viewMask[0]&directMask0 != 0) || (viewMask[1]&directMask1 != 0)) {
			if beh := matchDirectParameterExploitMasked(view, viewMask); beh != 0 {
				return beh
			}
		}
		if meta.component == httpValueOnly && len(rawSlice) >= 12 {
			// An outer form encoding can leave one URL layer on the
			// normalized view. Never infer another plus-to-space rewrite.
			if hasNorm && !meta.conflict && !meta.broken && !meta.overflow && !meta.filename &&
				len(view) <= maxNumericView && jsonDigit(view[0]) && maskHas(viewMask, '%') && peeledNumericSQL(view) {
				return HTTPBehaviorSQL
			}
			hasSlash := maskHas(rawMask, '\\')
			if hasSlash && meta.container == httpJSON && !meta.conflict && !meta.broken && !meta.overflow && !meta.truncated &&
				!meta.filename && meta.invalidEscapes == 0 && (jsonDigit(rawSlice[0]) || rawSlice[0] == '\\') && jsonNumericSQL(rawSlice) {
				return HTTPBehaviorSQL
			}
			hasPct := maskHas(rawMask, '%')
			hasQuote := maskHas(rawMask, '"')
			if !hasSlash && !hasQuote && !hasPct {
				// A plain token has neither escapes nor embedded literals.
				if isPureBase64Mask(rawMask) {
					return tryDecodeBase64ExploitToken(rawSlice)
				}
			} else if hasSlash || hasQuote || !hasNorm || isPureBase64Mask(viewMask) ||
				viewMask[0]&peeledTriggerMask0 != 0 || viewMask[1]&peeledTriggerMask1 != 0 {
				return peelHTTPParameterPayloadCold(rawSlice, hasSlash, hasPct, hasQuote, view)
			}
		}
	}
	return 0
}

// Interpret JSON string escapes before any embedded byte escapes.
// Neither view can grow. Consume the whole scalar or keep the original
// decision, and never expose this speculative view to a benign verifier.
func jsonNumericSQL(raw []byte) bool {
	if len(raw) > maxNumericView {
		return false
	}
	var buf [maxNumericView]byte
	field, ok := unescapeJSONFieldView(raw, buf[:0])
	if !ok {
		return false
	}
	if bytes.IndexByte(field, '\\') >= 0 {
		n := foldUnicodeHexEscapes(field, buf[:])
		field = buf[:n]
	}
	return decodedNumericSQL(field, true)
}

func peeledNumericSQL(view []byte) bool {
	if len(view) > maxNumericView {
		return false
	}
	var buf [maxNumericView]byte
	n := urlDecodeCasePreservingImpl(view, buf[:], false)
	return n < len(view) && decodedNumericSQL(buf[:n], true)
}

// Case-preserving views may contain either ASCII case. The mask is a
// necessary condition only. Exact matching still decides the outcome.
func maskLetter(m *[4]uint64, lower byte) bool {
	return m[1]&(uint64(0x100000001)<<(lower-'a'+1)) != 0
}

func isOffensiveScannerUA(ua []byte, m *[4]uint64, v *PVec2x) bool {
	if v[DimReconScannerSignal] >= 0.70 {
		return true
	}
	if maskLetter(m, 'v') && maskLetter(m, 'p') && maskLetter(m, 'n') && maskLetter(m, 's') &&
		containsAnyFold(ua, "openvas-vt", "openvasvt", "openvas/", "; openvas)") {
		return true
	}
	return maskLetter(m, 'z') && maskLetter(m, 'f') && containsMIMEFoldASCII(ua, "fuzz faster u fool") ||
		maskLetter(m, 'n') && maskLetter(m, 'u') && maskLetter(m, 'c') && maskLetter(m, 'l') && containsAnyFold(ua, "nuclei - ", "nuclei/") ||
		maskLetter(m, 'q') && maskLetter(m, 's') && maskHas(m, '/') && containsMIMEFoldASCII(ua, "sqlmap/") ||
		maskLetter(m, 'k') && maskLetter(m, 'n') && maskHas(m, '/') && containsMIMEFoldASCII(ua, "nikto/") ||
		maskHas(m, '.') && (maskHas(m, '_') || maskHas(m, '\'')) && containsAnyFold(ua, "_sql_injection.nasl", ".nasl'")
}

//go:noinline
func inspectLargeFieldTailsCold(rawSlice, normSlice []byte, hasNorm bool) HTTPBehavior {
	tail := rawSlice[len(rawSlice)-min(len(rawSlice), 2048):]
	if beh := inspectLargeFieldTail(tail); beh != 0 {
		return beh
	}
	if hasNorm && len(normSlice) > 0 {
		nt := normSlice[len(normSlice)-min(len(normSlice), 2048):]
		if !bytes.Equal(nt, tail) {
			return inspectLargeFieldTail(nt)
		}
	}
	return 0
}

func inspectLargeFieldTail(tail []byte) HTTPBehavior {
	if len(tail) == 0 {
		return 0
	}
	cues := peekPeelCues(tail)
	if beh := inspectPeelAndMarkup(tail, cues); beh != 0 {
		return beh
	}
	if bytes.IndexByte(tail, '%') >= 0 || bytes.IndexByte(tail, '+') >= 0 {
		var dec [2048]byte
		if n := urlDecodeCasePreservingForcePlus(tail, dec[:]); n > 0 && !bytes.Equal(tail, dec[:n]) {
			d := dec[:n]
			next := peekPeelCues(d)
			if beh := inspectPeelAndMarkup(d, next); beh != 0 {
				return beh
			}
			if beh := matchDirectWithCues(d, next); beh != 0 {
				return beh
			}
		}
	}
	return matchDirectWithCues(tail, cues)
}

// A single index lookup pass serves all recognizers for this view. A
// transformed view always gets its own index, even at the same length.
// The peeled core also checks embedded tags and event sinks. Keep the
// original precedence (raw and folded peeled checks, then raw and folded
// markup checks) while sharing each entity fold and its index.
func inspectPeelAndMarkup(b []byte, cues peelCue) HTTPBehavior {
	if beh := matchPeeledCore(b, cues); beh != 0 {
		return beh
	}
	if mayFoldHTMLEntity(b, cues) {
		// The initial entity verifier sees a shorter prefix than the
		// markup verifier. Beyond it, preserve both boundaries and
		// let raw markup win before considering later decoded evidence.
		if len(b) > peeledEntityLimit {
			if beh := matchPeeledEntityFolded(b); beh != 0 {
				return beh
			}
			return matchMarkupWithCues(b, cues)
		}
		return inspectPeeledEntityPair(b, cues)
	}
	return matchMarkupCore(b, cues&^(cueEmbed|cueAction))
}

//go:noinline
func inspectPeeledEntityPair(b []byte, cues peelCue) HTTPBehavior {
	var folded [2048]byte
	n, changed := foldHTMLNullAndEntities(b, folded[:])
	if !changed || n == 0 {
		return matchMarkupCore(b, cues&^(cueEmbed|cueAction))
	}
	d := folded[:n]
	next := peekPeelCues(d)
	if beh := matchPeeledCore(d, next); beh != 0 {
		return beh
	}
	if beh := matchMarkupCore(b, cues&^(cueEmbed|cueAction)); beh != 0 {
		return beh
	}
	return matchMarkupCore(d, next&^(cueEmbed|cueAction))
}

//go:noinline
func peelURLPathBase64(rawPath []byte) HTTPBehavior {
	if len(rawPath) < 12 {
		return 0
	}
	rem := rawPath
	checked := 0
	for len(rem) > 0 && checked < 8 {
		for len(rem) > 0 && rem[0] == '/' {
			rem = rem[1:]
		}
		if len(rem) == 0 {
			break
		}
		sl := bytes.IndexByte(rem, '/')
		seg := rem
		if sl >= 0 {
			seg = rem[:sl]
			rem = rem[sl+1:]
		} else {
			rem = nil
		}
		if len(seg) < 12 || len(seg) > 2048 {
			continue
		}
		checked++
		tok := seg
		if bytes.IndexByte(seg, '%') >= 0 {
			var dec [2048]byte
			n := urlDecodeCasePreserving(seg, dec[:])
			if n < 12 {
				continue
			}
			tok = dec[:n]
		}
		if beh := tryDecodeBase64ExploitToken(tok); beh != 0 {
			return beh
		}
	}
	return 0
}

// A copied proxy trace may occupy an entire form-encoded path argument.
// Every line, including the first, must be a typed diagnostic. Never
// excuse a path prefix, an unrelated directive or a trailing blank line.
func isProxyTraceTranscript(raw, b []byte) bool {
	if bytes.IndexAny(raw, ":\r\n") >= 0 {
		return false
	}
	hasID, hasIP := false, false
	for {
		line, rest, more := bytes.Cut(b, []byte("\r\n"))
		key, value, ok := bytes.Cut(line, []byte(": "))
		if !ok || len(key) < 4 || len(key) > 40 || !hasPrefixFoldASCII(key, "x-") {
			return false
		}
		for _, c := range key {
			if !isASCIILetter(c) && c != '-' {
				return false
			}
		}
		suffix := key[bytes.LastIndexByte(key, '-')+1:]
		switch {
		case eqFoldASCII(suffix, "id"):
			if len(value) < 12 || len(value) > 64 {
				return false
			}
			for _, c := range value {
				if c != '-' && !isHexChar(c) {
					return false
				}
			}
			hasID = true
		case eqFoldASCII(suffix, "ip"), eqFoldASCII(suffix, "for"):
			for {
				token, tail, comma := bytes.Cut(value, []byte(","))
				ip := parseTrustIPToken(token, false, false)
				if !ip.valid || ip.obfuscated || ip.syntaxInjection {
					return false
				}
				if !comma {
					break
				}
				value = tail
			}
			hasIP = true
		default:
			return false
		}
		if !more {
			return hasID && hasIP
		}
		b = rest
	}
}

func hasCRLFHeaderSplit(b []byte) bool {
	idx := bytes.Index(b, []byte("\r\n"))
	if idx < 0 || idx+4 >= len(b) {
		return false
	}
	rest := b[idx+2:]
	colon := bytes.IndexByte(rest, ':')
	if colon < 2 || colon > 40 {
		return false
	}
	hdr := rest[:colon]
	for i := 0; i < len(hdr); i++ {
		c := hdr[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (i > 0 && ((c >= '0' && c <= '9') || c == '-')) {
			continue
		}
		return false
	}
	return true
}

// Named entities have a terminating semicolon. Numeric forms can omit
// it, but must start with &#. Query separators alone require no folding.
func mayFoldHTMLEntity(b []byte, cues peelCue) bool {
	return cues&cueEntity != 0 || bytes.IndexByte(b, 0) >= 0 || bytes.Contains(b, []byte("&#"))
}

// foldHTMLNullAndEntities strips embedded NUL bytes and decodes HTML numeric entities
// (decimal &#0*DDD;?, hex &#x0*HH;?) and common active named entities (&lpar;, &rpar;,
// &colon;, &lt;, &gt;, &quot;, &apos;, &tab;, &newline;) into dst on the stack.
func foldHTMLNullAndEntities(src, dst []byte) (int, bool) {
	n := 0
	changed := false
	for i := 0; i < len(src) && n < len(dst); i++ {
		c := src[i]
		if c == 0 {
			changed = true
			continue
		}
		if c == '&' && i+2 < len(src) {
			if src[i+1] == '#' {
				j := i + 2
				base := uint32(10)
				if j < len(src) && (src[j] == 'x' || src[j] == 'X') {
					base = 16
					j++
				}
				val := uint32(0)
				digits := 0
				for j < len(src) && digits < 12 {
					d := src[j]
					var dv uint32
					if d >= '0' && d <= '9' {
						dv = uint32(d - '0')
					} else if base == 16 && d >= 'a' && d <= 'f' {
						dv = uint32(d-'a') + 10
					} else if base == 16 && d >= 'A' && d <= 'F' {
						dv = uint32(d-'A') + 10
					} else {
						break
					}
					if val < 0x100000 {
						val = val*base + dv
					}
					digits++
					j++
				}
				if digits > 0 && val >= 0x20 && val <= 0x7e {
					if j < len(src) && src[j] == ';' {
						j++
					}
					dst[n] = byte(val)
					n++
					i = j - 1
					changed = true
					continue
				}
			} else if rep, adv, ok := matchHTMLNamedEntity(src[i:]); ok {
				dst[n] = rep
				n++
				i += adv - 1
				changed = true
				continue
			}
		}
		dst[n] = c
		n++
	}
	return n, changed
}

func matchHTMLNamedEntity(s []byte) (byte, int, bool) {
	if len(s) < 4 || s[0] != '&' {
		return 0, 0, false
	}
	switch {
	case hasPrefixFoldASCII(s, "&lt;"):
		return '<', 4, true
	case hasPrefixFoldASCII(s, "&gt;"):
		return '>', 4, true
	case hasPrefixFoldASCII(s, "&tab;"):
		return '\t', 5, true
	case hasPrefixFoldASCII(s, "&lpar;"):
		return '(', 6, true
	case hasPrefixFoldASCII(s, "&rpar;"):
		return ')', 6, true
	case hasPrefixFoldASCII(s, "&quot;"):
		return '"', 6, true
	case hasPrefixFoldASCII(s, "&apos;"):
		return '\'', 6, true
	case hasPrefixFoldASCII(s, "&colon;"):
		return ':', 7, true
	case hasPrefixFoldASCII(s, "&newline;"):
		return '\n', 9, true
	}
	return 0, 0, false
}

func matchObfuscatedJSMarkupMasked(b []byte, m *[4]uint64) HTTPBehavior {
	if maskHas(m, '[') && maskHas(m, '(') {
		if maskHas(m, '{') && maskHas(m, '!') && maskHas(m, '+') &&
			(bytes.Contains(b, []byte("(+{}+[])")) || bytes.Contains(b, []byte("(![]+[])"))) &&
			(bytes.Contains(b, []byte("[+!![]]")) || bytes.Contains(b, []byte("[+!+[]]")) || bytes.Contains(b, []byte("[!![]]"))) {
			return HTTPBehaviorActiveMarkup
		}
		if maskHas(m, '\\') || maskHas(m, '+') || maskHas(m, '*') || maskHas(m, '.') {
			if matchFoldedJSGlobalBracket(b) {
				return HTTPBehaviorActiveMarkup
			}
		} else if hasJSGlobalBracketSink(b) {
			return HTTPBehaviorActiveMarkup
		}
	}
	if maskHas(m, '=') && maskLetter(m, 'o') && maskLetter(m, 'n') && hasHTMLEventSink(b) {
		return HTTPBehaviorActiveMarkup
	}
	if maskHas(m, '<') && matchActiveEmbedTags(b) {
		return HTTPBehaviorActiveMarkup
	}
	if maskHas(m, '=') && (maskHas(m, '"') || maskHas(m, '\'')) && maskHas(m, '/') &&
		(maskHas(m, '&') || maskHas(m, '(')) {
		if bytes.IndexByte(b, '/') >= 0 && (containsMIMEFoldASCII(b, `"/onerror="`) || containsMIMEFoldASCII(b, `'/onerror='`) || containsMIMEFoldASCII(b, `"/onload="`)) &&
			(containsMIMEFoldASCII(b, "&lpar;") || containsMIMEFoldASCII(b, "&#") || bytes.IndexByte(b, '(') >= 0) {
			return HTTPBehaviorActiveMarkup
		}
	}
	if maskHas(m, 0) || maskHas(m, '&') && (maskHas(m, '#') && bytes.Contains(b, []byte("&#")) || maskHas(m, ';') && hasNamedEntity(b)) {
		return matchObfuscatedJSMarkupEntityFolded(b)
	}
	return 0
}

func hasNamedEntity(b []byte) bool {
	for len(b) >= 4 {
		i := bytes.IndexByte(b, '&')
		if i < 0 {
			return false
		}
		if _, _, ok := matchHTMLNamedEntity(b[i:]); ok {
			return true
		}
		b = b[i+1:]
	}
	return false
}

func matchObfuscatedJSMarkup(b []byte) HTTPBehavior {
	return matchMarkupWithCues(b, peekPeelCues(b))
}

func matchMarkupWithCues(b []byte, cues peelCue) HTTPBehavior {
	if beh := matchMarkupCore(b, cues); beh != 0 {
		return beh
	}
	if mayFoldHTMLEntity(b, cues) {
		return matchObfuscatedJSMarkupEntityFolded(b)
	}
	return 0
}

//go:noinline
func matchObfuscatedJSMarkupEntityFolded(b []byte) HTTPBehavior {
	var folded [2048]byte
	if n, changed := foldHTMLNullAndEntities(b, folded[:]); changed && n > 0 {
		cues := peekPeelCues(folded[:n])
		if beh := matchMarkupCore(folded[:n], cues); beh != 0 {
			return beh
		}
		if beh := matchPeeledCore(folded[:n], cues); beh != 0 {
			return beh
		}
	}
	return 0
}

//go:noinline
func matchFoldedJSGlobalBracket(b []byte) bool {
	slash, plus := bytes.IndexByte(b, '\\') >= 0, bytes.IndexByte(b, '+') >= 0
	if !slash && !plus && !bytes.Contains(b, []byte("/*")) && !containsMIMEFoldASCII(b, ".source") {
		return hasJSGlobalBracketSink(b)
	}
	// Even an identity fold is bounded by the staging buffer.
	if !potentialJSFold(b, slash, plus) {
		return hasJSGlobalBracketSink(b[:min(len(b), 2048)])
	}
	var folded [2048]byte
	fn := foldJSObfuscation(b, folded[:])
	return fn > 0 && hasJSGlobalBracketSink(folded[:fn])
}

// Every rewrite in foldJSObfuscation starts with a hex escape,
// a block comment, a regexp source or a quoted concatenation.
// A possible rewrite still goes through the full grammar.
func potentialJSFold(b []byte, slash, plus bool) bool {
	if slash {
		for tail := b; len(tail) >= 4; {
			i := bytes.IndexByte(tail, '\\')
			if i < 0 || i+3 >= len(tail) {
				break
			}
			if c := tail[i+1] | 32; c == 'x' || c == 'u' {
				return true
			}
			tail = tail[i+1:]
		}
	}
	if bytes.IndexByte(b, '/') >= 0 && (bytes.Contains(b, []byte("/*")) || containsMIMEFoldASCII(b, ".source")) {
		return true
	}
	if plus {
		for tail := b; len(tail) >= 3; {
			i := bytes.IndexByte(tail, '+')
			if i < 0 || i+1 >= len(tail) {
				break
			}
			j := i + 1
			for j < len(tail) && tail[j] == ' ' {
				j++
			}
			if j == len(tail) {
				break
			}
			if q := tail[j]; q == '\'' || q == '"' {
				return true
			}
			tail = tail[j:]
		}
	}
	return false
}

// Bind src to the current opening tag. A standalone load or attribute
// breakout has different semantics from an ordinary link in a document.
func matchActiveEmbedTags(b []byte) bool {
	b = trimASCIISpaceBytes(b)
	for rest := b; len(rest) > 0; {
		i := bytes.IndexByte(rest, '<')
		if i < 0 {
			break
		}
		after := rest[i+1:]
		rest = after
		if len(after) < 6 {
			break
		}
		script := hasPrefixFoldASCII(after, "script")
		if !script && !hasPrefixFoldASCII(after, "iframe") {
			continue
		}
		if len(after) > 6 && after[6] > ' ' && after[6] != '/' && after[6] != '>' {
			continue
		}
		end := bytes.IndexAny(after, "<>")
		if end < 0 {
			end = len(after)
		}
		tag := after[6:end]
		rest = after[end:]
		body := rest
		if len(body) > 0 && body[0] == '>' {
			body = body[1:]
		}
		if closeAt := bytes.IndexByte(body, '<'); closeAt >= 0 {
			body = body[:closeAt]
		}
		if script && scriptAction(body) {
			return true
		}
		prefix := b[:len(b)-len(after)-1]
		standalone := len(prefix) == 0
		for len(tag) > 0 {
			a := indexFoldASCII(tag, "src")
			if a < 0 {
				break
			}
			key := a == 0 || tag[a-1] <= ' ' || tag[a-1] == '/'
			tag = tag[a+3:]
			if !key {
				continue
			}
			for len(tag) > 0 && tag[0] <= ' ' {
				tag = tag[1:]
			}
			if len(tag) == 0 || tag[0] != '=' {
				continue
			}
			src, rem := markupValue(tag[1:])
			if activeSourceScheme(tag[1:]) && !eqFoldASCII(src, "javascript:void(0)") {
				return true
			}
			tag = rem
			if (standalone && len(trimASCIISpaceBytes(rem)) == 0 || after[6] == '/' || (len(prefix) > 0 && prefix[len(prefix)-1] == '<')) &&
				(hasPrefixFoldASCII(src, "http:") || hasPrefixFoldASCII(src, "https:") || bytes.HasPrefix(src, []byte("//"))) {
				return true
			}
		}
	}
	if containsMIMEFoldASCII(b, "<object") && containsMIMEFoldASCII(b, "text/html") && containsMIMEFoldASCII(b, "<param") {
		return true
	}
	if containsMIMEFoldASCII(b, "<embed") && (containsMIMEFoldASCII(b, "code=http") || containsMIMEFoldASCII(b, "src=http")) {
		return true
	}
	return containsMIMEFoldASCII(b, "<svg") && containsMIMEFoldASCII(b, "<use") && containsMIMEFoldASCII(b, "data:image/svg+xml;base64,")
}

// Match an active scheme at the start of this src value, including
// whitespace between scheme characters. A later URL cannot supply it.
func activeSourceScheme(b []byte) bool {
	for len(b) > 0 && b[0] <= ' ' {
		b = b[1:]
	}
	if len(b) > 0 && (b[0] == '"' || b[0] == '\'') {
		b = b[1:]
	}
	if len(b) < 5 {
		return false
	}
	switch b[0] | 32 {
	case 'd':
		return hasPrefixFoldASCII(b, "data:text/html") || hasPrefixFoldASCII(b, "data:image/svg+xml")
	case 'j', 'v':
	default:
		return false
	}
	scheme := "javascript:"
	if b[0]|32 == 'v' {
		scheme = "vbscript:"
	}
	for j := 0; j < len(scheme); j++ {
		for len(b) > 0 && b[0] <= ' ' {
			b = b[1:]
		}
		if len(b) == 0 || asciiLowerLUT[b[0]] != scheme[j] {
			return false
		}
		b = b[1:]
	}
	return true
}

func matchMarkupCore(b []byte, cues peelCue) HTTPBehavior {
	if bytes.IndexByte(b, '[') >= 0 && bytes.IndexByte(b, '(') >= 0 &&
		(cues&cueReceiver != 0 || bytes.IndexByte(b, '\\') >= 0 || bytes.Contains(b, []byte("/*")) || bytes.IndexByte(b, '+') >= 0 || containsMIMEFoldASCII(b, ".source")) {
		if (bytes.Contains(b, []byte("(+{}+[])")) || bytes.Contains(b, []byte("(![]+[])"))) &&
			(bytes.Contains(b, []byte("[+!![]]")) || bytes.Contains(b, []byte("[+!+[]]")) || bytes.Contains(b, []byte("[!![]]"))) {
			return HTTPBehaviorActiveMarkup
		}
		if matchFoldedJSGlobalBracket(b) {
			return HTTPBehaviorActiveMarkup
		}
	}
	if cues&cueAction != 0 && hasHTMLEventSink(b) {
		return HTTPBehaviorActiveMarkup
	}
	if cues&cueEmbed != 0 && matchActiveEmbedTags(b) {
		return HTTPBehaviorActiveMarkup
	}
	if cues&cueScript != 0 && (containsMIMEFoldASCII(b, `"/onerror="`) || containsMIMEFoldASCII(b, `'/onerror='`) || containsMIMEFoldASCII(b, `"/onload="`)) &&
		(containsMIMEFoldASCII(b, "&lpar;") || containsMIMEFoldASCII(b, "&#") || bytes.IndexByte(b, '(') >= 0) {
		return HTTPBehaviorActiveMarkup
	}
	return 0
}

// Only the value assigned to the event can supply an execution primitive.
// Document lookups, labels and calls in sibling attributes are independent.
func hasHTMLEventSink(b []byte) bool {
	// Five letters for the event name and at least five bytes for
	// an operation. Separators in shorter spans cannot qualify.
	for len(b) >= 11 {
		i := bytes.IndexByte(b[:len(b)-5], '=')
		if i < 0 {
			return false
		}
		before := b[:i]
		b = b[i+1:]
		end := len(before)
		for end > 0 && before[end-1] <= ' ' {
			end--
		}
		if end < 5 {
			continue
		}
		start := end
		for start > 0 && end-start < 22 && isASCIILetter(before[start-1]) {
			start--
		}
		if end-start < 5 || before[start]|32 != 'o' || before[start+1]|32 != 'n' || eqFoldASCII(before[start:start+4], "only") {
			continue
		}
		if start > 0 {
			switch before[start-1] {
			case ' ', '\t', '\r', '\n', '\f', '<', '/', '"', '\'', '+':
			default:
				continue
			}
		}
		value, rest := markupValue(b)
		if scriptAction(value) {
			return true
		}
		b = rest
	}
	return false
}

func markupValue(b []byte) (value, rest []byte) {
	for len(b) > 0 && b[0] <= ' ' {
		b = b[1:]
	}
	if len(b) == 0 {
		return nil, nil
	}
	if q := b[0]; q == '"' || q == '\'' {
		b = b[1:]
		if j := bytes.IndexByte(b, q); j >= 0 {
			return b[:j], b[j+1:]
		}
	} else if j := bytes.IndexAny(b, " \t\r\n\f>"); j >= 0 {
		return b[:j], b[j+1:]
	}
	return b, nil
}

// Match an executable operation at a token boundary. Descriptive text such
// as an alert label or a document property accessor is insufficient.
func scriptAction(b []byte) bool {
	for i := 0; i < len(b); {
		// A string argument can contain display options such as location=.
		// Keep method names outside literals and resume after the close.
		if quote := b[i]; quote == '\'' || quote == '"' {
			i++
			for i < len(b) {
				c := b[i]
				i++
				if c == '\\' && i < len(b) {
					i++
					continue
				}
				if c == quote || c == '\r' || c == '\n' {
					break
				}
			}
			continue
		}
		if !isWordByte(b[i]) && b[i] != '$' {
			i++
			continue
		}
		j := i + 1
		for j < len(b) && (isWordByte(b[j]) || b[j] == '$') {
			j++
		}
		start := i
		id := b[start:j]
		i = j
		for i < len(b) && b[i] <= ' ' {
			i++
		}
		if i == len(b) {
			return false
		}
		switch b[i] {
		case '(', '`':
			if eqFoldASCII(id, "alert") || eqFoldASCII(id, "prompt") || eqFoldASCII(id, "confirm") ||
				eqFoldASCII(id, "eval") || eqFoldASCII(id, "atob") || eqFoldASCII(id, "fetch") ||
				string(id) == "Function" || eqFoldASCII(id, "settimeout") || eqFoldASCII(id, "setinterval") {
				return true
			}
		case '.':
			if eqFoldASCII(id, "document") && (hasPrefixFoldASCII(b[i:], ".cookie") || hasPrefixFoldASCII(b[i:], ".domain") || hasPrefixFoldASCII(b[i:], ".write(") || hasPrefixFoldASCII(b[i:], ".writeln(")) {
				return true
			}
		case '=':
			if (start == 0 || b[start-1] != '?' && b[start-1] != '&') && i+1 < len(b) && b[i+1] != '=' && b[i+1] != '>' && (eqFoldASCII(id, "location") || eqFoldASCII(id, "innerhtml") || eqFoldASCII(id, "outerhtml")) {
				return true
			}
		case '/':
			if eqFoldASCII(id, "throw") {
				return true
			}
		}
	}
	return false
}

// foldJSObfuscation performs a single bounded pass over b into dst, stripping /*...*/ comments,
// decoding \xHH, \u00HH, \u{0*HH}, and \DDD ASCII escapes, converting /lit/.source to 'lit',
// and collapsing adjacent quote concatenations ('a'+'b' -> 'ab').
func foldJSObfuscation(b, dst []byte) int {
	var stage1 [2048]byte
	n := 0
	limit := min(len(dst), len(stage1))
	for i := 0; i < len(b) && n < limit; i++ {
		if b[i] == '/' && i+3 < len(b) && b[i+1] == '*' {
			end := bytes.Index(b[i+2:], []byte("*/"))
			if end >= 0 {
				i += 3 + end
				continue
			}
		}
		if b[i] == '/' && i+9 < len(b) && (n == 0 || stage1[n-1] == '[' || stage1[n-1] == '+' || stage1[n-1] == '(' || stage1[n-1] == ' ') {
			sl := bytes.IndexByte(b[i+1:min(len(b), i+32)], '/')
			if sl >= 1 && i+2+sl+7 <= len(b) && eqFoldASCII(b[i+2+sl:i+2+sl+7], ".source") {
				lit := b[i+1 : i+1+sl]
				cleanLit := true
				for k := 0; k < len(lit); k++ {
					if lit[k] < 0x20 || lit[k] > 0x7e || lit[k] == '\'' || lit[k] == '\r' || lit[k] == '\n' {
						cleanLit = false
						break
					}
				}
				if cleanLit && n+len(lit)+2 <= limit {
					stage1[n] = '\''
					n++
					n += copy(stage1[n:limit], lit)
					stage1[n] = '\''
					n++
					i += 1 + sl + 7
					continue
				}
			}
		}
		if b[i] == '\\' && i+3 < len(b) {
			if b[i+1] == 'x' || b[i+1] == 'X' {
				hi, ok1 := hexNibble(b[i+2])
				lo, ok2 := hexNibble(b[i+3])
				if ok1 && ok2 {
					ch := (hi << 4) | lo
					if ch >= 0x20 && ch <= 0x7e {
						stage1[n] = ch
						n++
						i += 3
						continue
					}
				}
			} else if b[i+1] == 'u' || b[i+1] == 'U' {
				if b[i+2] == '{' {
					rb := bytes.IndexByte(b[i+3:min(len(b), i+11)], '}')
					if rb >= 1 {
						hexSpan := b[i+3 : i+3+rb]
						val := uint32(0)
						okHex := true
						for k := 0; k < len(hexSpan); k++ {
							nib, ok := hexNibble(hexSpan[k])
							if !ok {
								okHex = false
								break
							}
							val = (val << 4) | uint32(nib)
						}
						if okHex && val >= 0x20 && val <= 0x7e {
							stage1[n] = byte(val)
							n++
							i += 3 + rb
							continue
						}
					}
				} else if i+5 < len(b) && b[i+2] == '0' && b[i+3] == '0' {
					hi, ok1 := hexNibble(b[i+4])
					lo, ok2 := hexNibble(b[i+5])
					if ok1 && ok2 {
						ch := (hi << 4) | lo
						if ch >= 0x20 && ch <= 0x7e {
							stage1[n] = ch
							n++
							i += 5
							continue
						}
					}
				}
			}
		}
		stage1[n] = b[i]
		n++
	}
	s1 := stage1[:n]
	m := 0
	for i := 0; i < len(s1) && m < len(dst); i++ {
		q := s1[i]
		if q == '\'' || q == '"' {
			j := i + 1
			for j < len(s1) && s1[j] == ' ' {
				j++
			}
			if j < len(s1) && s1[j] == '+' {
				j++
				for j < len(s1) && s1[j] == ' ' {
					j++
				}
				if j < len(s1) && s1[j] == q {
					i = j
					continue
				}
			}
		}
		dst[m] = q
		m++
	}
	return m
}

var jsGlobalReceivers = [...]string{"window", "top", "parent", "self", "frames", "this", "globalthis"}
var jsDangerousSinks = [...]string{"alert", "eval", "prompt", "confirm", "function", "settimeout", "setinterval", "atob"}

func hasJSGlobalBracketSink(b []byte) bool {
	for i := 3; i+6 < len(b); i++ {
		off := bytes.IndexByte(b[i:len(b)-6], '[')
		if off < 0 {
			return false
		}
		i += off
		matchedRecv := false
		for _, r := range jsGlobalReceivers {
			if i >= len(r) && eqFoldASCII(b[i-len(r):i], r) {
				if i == len(r) || !isPickleIdentChar(b[i-len(r)-1]) {
					matchedRecv = true
					break
				}
			}
		}
		if !matchedRecv {
			continue
		}
		j := i + 1
		for j < len(b) && b[j] == ' ' {
			j++
		}
		if j+5 >= len(b) {
			continue
		}
		q := b[j]
		if q != '\'' && q != '"' && q != '`' {
			continue
		}
		rest := b[j+1:]
		closeQ := bytes.IndexByte(rest, q)
		if closeQ < 4 || closeQ > 16 || j+1+closeQ+1 >= len(b) {
			continue
		}
		k := j + 1 + closeQ + 1
		for k < len(b) && b[k] == ' ' {
			k++
		}
		if k >= len(b) || b[k] != ']' {
			continue
		}
		prop := rest[:closeQ]
		for _, sink := range jsDangerousSinks {
			if eqFoldASCII(prop, sink) {
				after := trimASCIISpaceBytes(b[k+1:])
				if (len(after) > 0 && after[0] == '(') || containsAnyFold(b, "document", "cookie", "domain", "eval") {
					return true
				}
			}
		}
	}
	return false
}

func isPickleIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '$'
}

func isCleanShellCommandSpan(b []byte, allowUTF8 bool) bool {
	for i := 0; i < len(b); i++ {
		c := b[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == ' ' || c == '.' || c == '-' || c == '_' || c == '/' || c == ':' {
			continue
		}
		if allowUTF8 && c >= 0x80 {
			continue
		}
		return false
	}
	return true
}

func matchDirectParameterExploitMasked(b []byte, m *[4]uint64) HTTPBehavior {
	if (maskHas(m, '%') && maskHas(m, '{')) || maskHas(m, '@') {
		if (bytes.Contains(b, []byte("%{")) && (containsMIMEFoldASCII(b, "#context") || containsMIMEFoldASCII(b, "@ognl.") ||
			containsMIMEFoldASCII(b, "@java.lang.") || containsMIMEFoldASCII(b, "processbuilder") ||
			containsMIMEFoldASCII(b, "_memberaccess") || containsMIMEFoldASCII(b, "getruntime"))) ||
			(containsMIMEFoldASCII(b, "@java.lang.system@") || containsMIMEFoldASCII(b, "@java.lang.runtime@")) {
			return HTTPBehaviorTemplateProbe
		}
	}
	if maskHas(m, '-') && maskHas(m, '_') {
		if containsMIMEFoldASCII(b, "allow_url_include") && (containsMIMEFoldASCII(b, "-d ") || containsMIMEFoldASCII(b, "-d+")) {
			return HTTPBehaviorCommand
		}
	}
	if maskHas(m, '(') && (maskHas(m, '&') || maskHas(m, '.')) {
		if containsMIMEFoldASCII(b, "scripttimeout") ||
			((containsMIMEFoldASCII(b, "ev al") || containsMIMEFoldASCII(b, "eval(") || containsMIMEFoldASCII(b, "eval (")) &&
				bytes.Contains(b, []byte(`"&"`)) && containsAnyFold(b, "createobject", "wscript", "execute", "server.")) {
			return HTTPBehaviorCommand
		}
	}
	if maskHas(m, '`') {
		if matchBacktickCmd(b) {
			return HTTPBehaviorCommand
		}
	}
	if maskHas(m, '|') || maskHas(m, ';') || maskHas(m, '&') &&
		(maskHas(m, ' ') || maskHas(m, '$') || maskHas(m, '+') || maskLetter(m, 'w') && maskLetter(m, 'h') && maskLetter(m, 'i')) {
		if matchShellSeparatorCmd(b) {
			return HTTPBehaviorCommand
		}
	}
	if maskHas(m, '/') && maskHas(m, '*') && maskHas(m, '!') {
		if bytes.Contains(b, []byte("/*!")) && containsMIMEFoldASCII(b, "union") && containsMIMEFoldASCII(b, "select") {
			return HTTPBehaviorSQL
		}
	}
	if maskHas(m, '(') && (maskHas(m, '=') || maskHas(m, '!')) && maskHas(m, '_') {
		if (containsMIMEFoldASCII(b, "json_extract(") || containsMIMEFoldASCII(b, "json_depth(")) &&
			containsAnyFold(b, " and ", " or ") && (bytes.IndexByte(b, '=') >= 0 || bytes.Contains(b, []byte("!="))) {
			return HTTPBehaviorSQL
		}
	}
	if maskHas(m, '@') && maskHas(m, ' ') {
		if containsMIMEFoldASCII(b, "declare @") && containsAnyFold(b, "select @", "master.sys.", "system_user") {
			return HTTPBehaviorSQL
		}
	}
	if maskHas(m, '\'') && maskHas(m, '|') && (maskHas(m, '#') || maskHas(m, '-')) {
		if bytes.Contains(b, []byte("||")) && containsMIMEFoldASCII(b, "=(select ") &&
			(bytes.IndexByte(b, '#') >= 0 || bytes.Contains(b, []byte("--"))) {
			return HTTPBehaviorSQL
		}
	}
	if maskHas(m, '*') && maskHas(m, ' ') && (b[0] == ' ' || (b[0]|0x20) == 's') {
		tb := trimASCIISpaceBytes(b)
		if hasPrefixFoldASCII(tb, "select * from ") {
			tail := tb[len("select * from "):]
			if hasPrefixFoldASCII(tail, "all_tables") || hasPrefixFoldASCII(tail, "dba_users") ||
				hasPrefixFoldASCII(tail, "v$version") || hasPrefixFoldASCII(tail, "information_schema.") ||
				hasPrefixFoldASCII(tail, "pg_catalog.") || hasPrefixFoldASCII(tail, "sqlite_master") {
				return HTTPBehaviorSQL
			}
		}
	}
	if maskHas(m, '$') || (maskHas(m, '(') && (maskHas(m, '.') || maskHas(m, '=') || maskHas(m, ';'))) ||
		(maskHas(m, ':') && maskHas(m, '.')) {
		if beh := matchNoSQLOrLDAPMasked(b, m); beh != 0 {
			return beh
		}
	}
	return 0
}

func matchDirectParameterExploit(b []byte) HTTPBehavior {
	return matchDirectWithCues(b, peekPeelCues(b))
}

func matchDirectWithCues(b []byte, cues peelCue) HTTPBehavior {
	// Struts2 / OGNL parameter expressions
	if cues&(cueVM|cueDirect) != 0 {
		if (bytes.Contains(b, []byte("%{")) && (containsMIMEFoldASCII(b, "#context") || containsMIMEFoldASCII(b, "@ognl.") ||
			containsMIMEFoldASCII(b, "@java.lang.") || containsMIMEFoldASCII(b, "processbuilder") ||
			containsMIMEFoldASCII(b, "_memberaccess") || containsMIMEFoldASCII(b, "getruntime"))) ||
			(containsMIMEFoldASCII(b, "@java.lang.system@") || containsMIMEFoldASCII(b, "@java.lang.runtime@")) {
			return HTTPBehaviorTemplateProbe
		}
		// PHP CGI command-line flag injection
		if containsMIMEFoldASCII(b, "allow_url_include") && (containsMIMEFoldASCII(b, "-d ") || containsMIMEFoldASCII(b, "-d+")) {
			return HTTPBehaviorCommand
		}
		// VBScript obfuscated Eval/Execute concatenation
		if containsMIMEFoldASCII(b, "scripttimeout") ||
			((containsMIMEFoldASCII(b, "ev al") || containsMIMEFoldASCII(b, "eval(") || containsMIMEFoldASCII(b, "eval (")) &&
				bytes.Contains(b, []byte(`"&"`)) && containsAnyFold(b, "createobject", "wscript", "execute", "server.")) {
			return HTTPBehaviorCommand
		}
	}
	if matchBacktickCmd(b) || cues&cueShell != 0 && hasShellSeparator(b) && matchShellOperands(b) {
		return HTTPBehaviorCommand
	}
	if cues&(cueSQL|cueUnion|cueDirect) != 0 {
		if bytes.Contains(b, []byte("/*!")) && containsMIMEFoldASCII(b, "union") && containsMIMEFoldASCII(b, "select") {
			return HTTPBehaviorSQL
		}
		if (containsMIMEFoldASCII(b, "json_extract(") || containsMIMEFoldASCII(b, "json_depth(")) &&
			containsAnyFold(b, " and ", " or ") && (bytes.IndexByte(b, '=') >= 0 || bytes.Contains(b, []byte("!="))) {
			return HTTPBehaviorSQL
		}
		if containsMIMEFoldASCII(b, "declare @") && containsAnyFold(b, "select @", "master.sys.", "system_user") {
			return HTTPBehaviorSQL
		}
		if bytes.IndexByte(b, '\'') >= 0 && bytes.Contains(b, []byte("||")) &&
			containsMIMEFoldASCII(b, "=(select ") && (bytes.IndexByte(b, '#') >= 0 || bytes.Contains(b, []byte("--"))) {
			return HTTPBehaviorSQL
		}
		if hasPrefixFoldASCII(trimASCIISpaceBytes(b), "select * from ") {
			tail := trimASCIISpaceBytes(b)[len("select * from "):]
			if hasPrefixFoldASCII(tail, "all_tables") || hasPrefixFoldASCII(tail, "dba_users") ||
				hasPrefixFoldASCII(tail, "v$version") || hasPrefixFoldASCII(tail, "information_schema.") ||
				hasPrefixFoldASCII(tail, "pg_catalog.") || hasPrefixFoldASCII(tail, "sqlite_master") {
				return HTTPBehaviorSQL
			}
		}
	}
	return matchKnownDatabaseSyntax(b, cues)
}

// Keep the command verb inside the matching substitution.
func shellSubstitution(b []byte) bool {
	for len(b) > 2 {
		i := bytes.Index(b, []byte("$("))
		if i < 0 {
			return false
		}
		b = b[i+2:]
		p, _, ok := bytes.Cut(b, []byte(")"))
		if !ok {
			return false
		}
		p = trimASCIISpaceBytes(p)
		if len(p) <= 160 && (eqFoldASCII(p, "whoami") || hasPrefixFoldASCII(p, "uname ") ||
			hasPrefixFoldASCII(p, "curl ") || hasPrefixFoldASCII(p, "wget ") || hasPrefixFoldASCII(p, "nslookup ") ||
			hasPrefixFoldASCII(p, "ping -c ") || hasPrefixFoldASCII(p, "printf ")) {
			return true
		}
	}
	return false
}

func matchBacktickCmd(b []byte) bool {
	bt1 := bytes.IndexByte(b, '`')
	if bt1 < 0 || bt1+3 >= len(b) {
		return false
	}
	bt2 := bytes.IndexByte(b[bt1+1:], '`')
	if bt2 < 2 || bt2 > 160 {
		return false
	}
	inner := trimASCIISpaceBytes(b[bt1+1 : bt1+1+bt2])
	isNetCmd := hasPrefixFoldASCII(inner, "curl ") || hasPrefixFoldASCII(inner, "wget ")
	return isCleanShellCommandSpan(inner, isNetCmd) &&
		(hasPrefixFoldASCII(inner, "ping ") || isNetCmd ||
			hasPrefixFoldASCII(inner, "nslookup ") ||
			hasPrefixFoldASCII(inner, "cat /") || eqFoldASCII(inner, "whoami") ||
			(eqFoldASCII(inner, "id") && shellCommandPosition(b[:bt1])))
}

func shellCommandPosition(prefix []byte) bool {
	prefix = trimASCIISpaceBytes(prefix)
	if bytes.HasSuffix(prefix, []byte("--exec=")) {
		return true
	}
	if n := len(prefix); n > 0 {
		switch prefix[n-1] {
		case ';', '|', '&':
			return true
		}
	}
	return false
}

func separatedCommand(b []byte, name string) bool {
	for len(b) > len(name) {
		i := bytes.IndexAny(b, ";|&")
		if i < 0 {
			return false
		}
		c := b[i]
		b = b[i+1:]
		if c == '&' && (len(b) == 0 || b[0] != '&') {
			continue
		}
		if c == '&' {
			b = b[1:]
		}
		for len(b) > 0 && (b[0] == ' ' || b[0] == '\t') {
			b = b[1:]
		}
		if hasPrefixFoldASCII(b, name) && (len(b) == len(name) || !isWordByte(b[len(name)]) && b[len(name)] != '-' && b[len(name)] != '.') {
			return true
		}
	}
	return false
}

func hasShellSeparator(b []byte) bool {
	return bytes.IndexByte(b, '|') >= 0 || bytes.IndexByte(b, ';') >= 0 || bytes.IndexByte(b, '&') >= 0
}

func matchShellSeparatorCmd(b []byte) bool {
	return hasShellSeparator(b) && peekPeelCues(b)&cueShell != 0 && matchShellOperands(b)
}

// The caller has verified a separator and a shell cue on this view.
func matchShellOperands(b []byte) bool {
	if containsMIMEFoldASCII(b, "whoami") && separatedCommand(b, "whoami") && !containsMIMEFoldASCII(b, "echo ") {
		return true
	}
	if containsMIMEFoldASCII(b, "&& ls /etc") || containsMIMEFoldASCII(b, "; ls /etc") || containsMIMEFoldASCII(b, "| ls /etc") {
		return true
	}
	if (containsMIMEFoldASCII(b, ";wget http") || containsMIMEFoldASCII(b, ";curl http") ||
		containsMIMEFoldASCII(b, "|wget http") || containsMIMEFoldASCII(b, "|curl http") ||
		containsMIMEFoldASCII(b, "rm -rf /tmp/")) &&
		(containsMIMEFoldASCII(b, "chmod ") || containsMIMEFoldASCII(b, "http://") || containsMIMEFoldASCII(b, "https://")) {
		return true
	}
	if containsMIMEFoldASCII(b, "$ifs") &&
		containsAnyFold(b, "getent", "echo", "cat", "curl", "wget", "whoami", "$((") {
		return true
	}
	if containsAnyFold(b, "getent hosts", "getent+hosts") ||
		(containsMIMEFoldASCII(b, "set /a ") && bytes.IndexByte(b, '*') >= 0) {
		return true
	}
	if containsMIMEFoldASCII(b, "cat ") && bytes.IndexAny(b, `'"`) >= 0 {
		return hasQuoteSplitCatEtc(b)
	}
	return false
}

//go:noinline
func hasQuoteSplitCatEtc(b []byte) bool {
	var stripped [512]byte
	sn := stripQuotesAndBackslashes(b, stripped[:])
	return sn >= 10 && containsAnyFold(stripped[:sn], "/etc/passwd", "/etc/shadow")
}

func stripQuotesAndBackslashes(src, dst []byte) int {
	n := 0
	for i := 0; i < len(src) && n < len(dst); i++ {
		c := src[i]
		if c == '\'' || c == '"' || c == '\\' {
			continue
		}
		dst[n] = c
		n++
	}
	return n
}

// The operator must occupy a key position and have a value. Isolated
// punctuation in another part of the field cannot establish either fact.
func hasObjectOperator(b []byte) bool {
	for len(b) > 3 {
		i := bytes.IndexByte(b, '$')
		if i < 0 {
			return false
		}
		prefix := b[:i]
		b = b[i+1:]
		for len(prefix) > 0 && prefix[len(prefix)-1] <= ' ' {
			prefix = prefix[:len(prefix)-1]
		}
		if len(prefix) > 0 && prefix[len(prefix)-1] != '{' && prefix[len(prefix)-1] != ',' {
			continue
		}
		j := 0
		for j < len(b) && j < 6 && isASCIILetter(b[j]) {
			j++
		}
		if j < 2 || j+1 >= len(b) || b[j] != ':' {
			continue
		}
		for _, op := range [...]string{"or", "ne", "gt", "gte", "lt", "lte", "regex"} {
			if eqFoldASCII(b[:j], op) {
				return true
			}
		}
	}
	return false
}

// A $where expression must occupy a property slot with its own value.
// A directive in a comment, rule literal or variable type is not a slot.
func hasWherePredicate(b []byte) bool {
	for off := 0; off < len(b); {
		i := indexFoldASCII(b[off:], "$where")
		if i < 0 {
			return false
		}
		i += off
		off = i + len("$where")
		keyEnd := off
		if i > 0 && (b[i-1] == '"' || b[i-1] == '\'') {
			if keyEnd == len(b) || b[keyEnd] != b[i-1] {
				continue
			}
			i--
			keyEnd++
		}
		before, after := trimASCIISpaceBytes(b[:i]), trimASCIISpaceBytes(b[keyEnd:])
		if len(before) > 0 && before[len(before)-1] != '{' && before[len(before)-1] != ',' {
			continue
		}
		if len(after) < 2 || after[0] != ':' {
			continue
		}
		expr := trimASCIISpaceBytes(after[1:])
		if hasPrefixFoldASCII(expr, "function") {
			return true
		}
		if len(expr) < 2 || expr[0] != '"' && expr[0] != '\'' {
			continue
		}
		// A quoted example in a JS declaration has a binding of its own.
		if n := len(before); n > 0 && before[n-1] == '{' {
			left := trimASCIISpaceBytes(before[:n-1])
			if len(left) > 0 && left[len(left)-1] == '=' && (hasPrefixFoldASCII(left, "const ") || hasPrefixFoldASCII(left, "let ") || hasPrefixFoldASCII(left, "var ")) &&
				!containsAnyFold(expr, "function", "sleep(", "eval(", "return ", "while(") {
				continue
			}
		}
		return true
	}
	return false
}

// Bind the operation to its db receiver. A simple read, or a variable
// passed by application code, does not by itself demonstrate injection.
func hasDatabaseCall(b []byte) bool {
	for off := 0; off < len(b); {
		i := indexFoldASCII(b[off:], "db.")
		if i < 0 {
			return false
		}
		i += off
		off = i + 3
		if i > 0 && isWordByte(b[i-1]) {
			continue
		}
		method := b[off:]
		for j := 0; j < len(method); j++ {
			if method[j] == '.' && j > 0 {
				method = method[j+1:]
				break
			}
			if !isWordByte(method[j]) {
				break
			}
		}
		if hasPrefixFoldASCII(method, "drop(") {
			return true
		}
		for _, op := range [...]string{"insert(", "update(", "remove(", "deleteone(", "deletemany(", "find("} {
			if !hasPrefixFoldASCII(method, op) {
				continue
			}
			arg := trimASCIISpaceBytes(method[len(op):])
			if len(arg) > 0 && (arg[0] == '{' || arg[0] == '[' || arg[0] == ')') &&
				(op != "find(" || bytes.IndexByte(arg, '$') >= 0) {
				return true
			}
		}
	}
	return false
}

// A compound LDAP filter starts with a predicate. Walk nested prefixes
// once, including malformed branches that have no closing sibling.
func hasCompoundFilter(b []byte) bool {
	if len(b) < 8 || bytes.IndexByte(b, '=') < 0 || bytes.IndexByte(b, '&') < 0 && bytes.IndexByte(b, '|') < 0 {
		return false
	}
	numericOnly := false
	for len(b) >= 8 {
		i := bytes.IndexByte(b, '(')
		if i < 0 {
			return false
		}
		b = b[i+1:]
		if len(b) < 7 || (b[0] != '&' && b[0] != '|') || b[1] != '(' {
			continue
		}
		start := b
		attr := b[2:]
		for len(attr) > 2 && (attr[0] == '&' || attr[0] == '|' || attr[0] == '!') && attr[1] == '(' {
			attr = attr[2:]
		}
		// Nested openings have the same first predicate. If it fails here,
		// a shorter prefix cannot add an operator or a sibling.
		b = attr
		numeric := attr[0] >= '0' && attr[0] <= '9'
		if numericOnly && !numeric {
			continue
		}
		j := 0
		for j < len(attr) && j < 96 && (isWordByte(attr[j]) || attr[j] == '-' || attr[j] == '.') {
			j++
		}
		if j == 0 || j == len(attr) {
			continue
		}
		if attr[j] == '>' || attr[j] == '<' || attr[j] == '~' {
			j++
		}
		// Plain equality conjunctions also describe normal directory lookups.
		// Require an alternative, negation, wildcard or numeric assertion.
		if j == len(attr) || attr[j] != '=' {
			continue
		}
		if !bytes.Contains(attr[j+1:], []byte(")(")) {
			return false
		}
		if numeric || bytes.IndexAny(start, "|!*") >= 0 {
			return true
		}
		// No later prefix can contain an alternative, wildcard or negation.
		numericOnly = true
	}
	return false
}

func matchNoSQLOrLDAPMasked(b []byte, m *[4]uint64) HTTPBehavior {
	if maskHas(m, '$') {
		if maskHas(m, ':') {
			if hasWherePredicate(b) {
				return HTTPBehaviorSQL
			}
			if (maskHas(m, '[') || maskHas(m, '{')) && (maskHas(m, '\'') || maskHas(m, ',') || maskHas(m, '"')) &&
				hasObjectOperator(b) {
				return HTTPBehaviorSQL
			}
		}
	}
	if maskHas(m, '.') && maskHas(m, '(') {
		if hasDatabaseCall(b) {
			return HTTPBehaviorSQL
		}
	}
	if maskHas(m, '(') && maskHas(m, ';') {
		if containsMIMEFoldASCII(b, "new date()") && containsMIMEFoldASCII(b, "while(") &&
			containsAnyFold(b, "-date", "curdate") {
			return HTTPBehaviorSQL
		}
	}
	if maskHas(m, '(') && maskHas(m, ')') && maskHas(m, '=') {
		if hasCompoundFilter(b) {
			return HTTPBehaviorSQL
		}
	}
	if maskHas(m, ':') && maskHas(m, '.') && maskHas(m, '=') {
		if bytes.Contains(b, []byte(":2.5.13.")) && bytes.Contains(b, []byte(":=")) {
			return HTTPBehaviorSQL
		}
	}
	return 0
}

func matchKnownDatabaseSyntax(b []byte, cues peelCue) HTTPBehavior {
	if cues&cueDatabase != 0 {
		if hasWherePredicate(b) {
			return HTTPBehaviorSQL
		}
		if hasObjectOperator(b) &&
			(bytes.IndexAny(b, "[{") >= 0) && (bytes.IndexAny(b, "',\"") >= 0) {
			return HTTPBehaviorSQL
		}
		if hasDatabaseCall(b) {
			return HTTPBehaviorSQL
		}
		if containsMIMEFoldASCII(b, "new date()") && containsMIMEFoldASCII(b, "while(") &&
			containsAnyFold(b, "-date", "curdate") {
			return HTTPBehaviorSQL
		}
		if bytes.Contains(b, []byte(":2.5.13.")) && bytes.Contains(b, []byte(":=")) {
			return HTTPBehaviorSQL
		}
	}
	if hasCompoundFilter(b) {
		return HTTPBehaviorSQL
	}
	return 0
}

// peelHTTPParameterPayloadCold peels \u00HH / \xHH JSON escapes, URL-decodes while preserving
// ASCII case, and peels strictly formatted Base64 scalar tokens on the stack.
//
//go:noinline
func peelHTTPParameterPayloadCold(b []byte, hasSlash, hasPct, hasQuote bool, checked []byte) HTTPBehavior {
	if len(b) < 12 || len(b) > 6144 {
		return 0
	}
	view := b

	// Step 1: Fold JSON \u00HH / \xHH escapes FIRST (so `\u0025` becomes `%` before URL-decoding).
	if hasSlash && (containsMIMEFoldASCII(view, `\u00`) || containsMIMEFoldASCII(view, `\x`)) {
		var uBuf [2048]byte
		un := foldUnicodeHexEscapes(view, uBuf[:])
		if un >= 8 {
			uView := uBuf[:un]
			if beh := matchObfuscatedJSMarkup(uView); beh != 0 {
				return beh
			}
			if beh := matchDirectParameterExploit(uView); beh != 0 {
				return beh
			}
			if beh := matchPeeledHighCertaintyExploit(uView); beh != 0 {
				return beh
			}
			view = uView
			hasPct = hasPct || bytes.IndexByte(view, '%') >= 0
			hasQuote = hasQuote || bytes.IndexByte(view, '"') >= 0
		}
	}

	// Step 2: Case-preserving URL decode (never lowercases, so Base64 stays intact).
	var decMask [4]uint64
	hasDecMask := false
	if hasPct {
		var urlBuf [2048]byte
		un := urlDecodeCasePreservingMasked(view, urlBuf[:], &decMask)
		hasDecMask = true
		if un >= 8 {
			urlView := urlBuf[:un]
			if !bytes.Equal(urlView, view) {
				// The scanner's normalized track can contain the exact same
				// bytes. Only reuse recognition on byte equality: folding case
				// or interpreting '+' differently can change the result.
				if !bytes.Equal(urlView, checked) {
					if (decMask[0]&jsMarkupMask0 != 0) || (decMask[1]&jsMarkupMask1 != 0) {
						if beh := matchObfuscatedJSMarkupMasked(urlView, &decMask); beh != 0 {
							return beh
						}
					}
					if (decMask[0]&directMask0 != 0) || (decMask[1]&directMask1 != 0) {
						if beh := matchDirectParameterExploitMasked(urlView, &decMask); beh != 0 {
							return beh
						}
					}
				}
				if (decMask[0]&peeledTriggerMask0 != 0) || (decMask[1]&peeledTriggerMask1 != 0) {
					if beh := matchPeeledHighCertaintyExploit(urlView); beh != 0 {
						return beh
					}
				}
				if maskHas(&decMask, '\\') && (containsMIMEFoldASCII(urlView, `\u00`) || containsMIMEFoldASCII(urlView, `\x`)) {
					var uBuf2 [2048]byte
					un2 := foldUnicodeHexEscapes(urlView, uBuf2[:])
					if un2 >= 8 {
						u2 := uBuf2[:un2]
						if beh := matchObfuscatedJSMarkup(u2); beh != 0 {
							return beh
						}
						if beh := matchDirectParameterExploit(u2); beh != 0 {
							return beh
						}
						if beh := matchPeeledHighCertaintyExploit(u2); beh != 0 {
							return beh
						}
						urlView = u2
						hasDecMask = false
					}
				}
				view = urlView
				hasQuote = hasQuote || maskHas(&decMask, '"')
			}
		}
	}

	view = trimASCIISpaceBytes(view)
	if len(view) < 12 {
		return 0
	}

	// Step 3: Try whole scalar value as a single strict Base64 token.
	if !hasDecMask || isPureBase64Mask(&decMask) {
		if beh := tryDecodeBase64ExploitToken(view); beh != 0 {
			return beh
		}
	}

	// Step 4: Try up to 4 quoted string literals inside JSON (`{"id":"<b64>"}`) or PHP serialized strings.
	if hasQuote && bytes.IndexByte(view, '"') >= 0 {
		rem := view
		checked := 0
		for len(rem) >= 14 && checked < 4 {
			q1 := bytes.IndexByte(rem, '"')
			if q1 < 0 || q1+13 >= len(rem) {
				break
			}
			after := rem[q1+1:]
			q2 := bytes.IndexByte(after, '"')
			if q2 < 0 {
				break
			}
			tok := after[:q2]
			if len(tok) >= 12 && len(tok) <= 2048 {
				checked++
				if beh := tryDecodeBase64ExploitToken(tok); beh != 0 {
					return beh
				}
			}
			rem = after[q2+1:]
		}
	}
	return 0
}

func urlDecodeCasePreservingMasked(src, dst []byte, mask *[4]uint64) int {
	plusAsSpace := bytes.IndexByte(src, '+') >= 0 && (bytes.Contains(src, []byte("%22")) || bytes.Contains(src, []byte("%3A")) ||
		bytes.Contains(src, []byte("%3a")) || bytes.Contains(src, []byte("%27")))
	n := 0
	for i := 0; i < len(src) && n < len(dst); i++ {
		c := src[i]
		if c == '%' && i+2 < len(src) {
			hi, ok1 := hexNibble(src[i+1])
			lo, ok2 := hexNibble(src[i+2])
			if ok1 && ok2 {
				c = (hi << 4) | lo
				i += 2
			}
		} else if plusAsSpace && c == '+' {
			c = ' '
		}
		dst[n] = c
		mask[c>>6] |= uint64(1) << (c & 63)
		n++
	}
	return n
}

func urlDecodeCasePreserving(src, dst []byte) int {
	plusAsSpace := bytes.IndexByte(src, '+') >= 0 && (bytes.Contains(src, []byte("%22")) || bytes.Contains(src, []byte("%3A")) ||
		bytes.Contains(src, []byte("%3a")) || bytes.Contains(src, []byte("%27")))
	return urlDecodeCasePreservingImpl(src, dst, plusAsSpace)
}

func urlDecodeCasePreservingForcePlus(src, dst []byte) int {
	return urlDecodeCasePreservingImpl(src, dst, true)
}

func urlDecodeCasePreservingImpl(src, dst []byte, plusAsSpace bool) int {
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
		} else if plusAsSpace && src[i] == '+' {
			dst[n] = ' '
			n++
			continue
		}
		dst[n] = src[i]
		n++
	}
	return n
}

func foldUnicodeHexEscapes(src, dst []byte) int {
	n := 0
	for i := 0; i < len(src) && n < len(dst); i++ {
		if src[i] == '\\' && i+3 < len(src) {
			if (src[i+1] == 'u' || src[i+1] == 'U') && i+5 < len(src) && src[i+2] == '0' && src[i+3] == '0' {
				hi, ok1 := hexNibble(src[i+4])
				lo, ok2 := hexNibble(src[i+5])
				if ok1 && ok2 {
					dst[n] = (hi << 4) | lo
					n++
					i += 5
					continue
				}
			} else if src[i+1] == 'x' || src[i+1] == 'X' {
				hi, ok1 := hexNibble(src[i+2])
				lo, ok2 := hexNibble(src[i+3])
				if ok1 && ok2 {
					dst[n] = (hi << 4) | lo
					n++
					i += 3
					continue
				}
			}
		}
		dst[n] = src[i]
		n++
	}
	return n
}

func hasMixedNonHexBase64(b []byte) bool {
	if len(b) < 16 || len(b) > 1536 || len(b)%4 == 1 {
		return false
	}
	hasUpperGZ := false
	hasLowerGZ := false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c >= 'G' && c <= 'Z' {
			hasUpperGZ = true
		} else if c >= 'g' && c <= 'z' {
			hasLowerGZ = true
		}
		if hasUpperGZ && hasLowerGZ {
			return true
		}
	}
	return false
}

//go:noinline
func tryDecodeBase64ExploitToken(tok []byte) HTTPBehavior {
	if len(tok) < 12 || len(tok) > 2048 {
		return 0
	}
	if eq := bytes.IndexByte(tok, '='); eq >= 0 {
		if len(tok)-eq > 2 {
			return 0
		}
		for k := eq; k < len(tok); k++ {
			if tok[k] != '=' {
				return 0
			}
		}
	}
	var decBuf [1536]byte
	dn, ok := decodeBase64NoAlloc(decBuf[:], tok)
	if !ok || dn < 8 {
		return 0
	}
	dec := decBuf[:dn]
	if !isPrintableUTF8Text(dec) {
		return 0
	}
	if beh := inspectPeelAndMarkup(dec, peekPeelCues(dec)); beh != 0 {
		return beh
	}
	if bytes.IndexByte(dec, '%') >= 0 {
		var uDec [1536]byte
		un := urlDecodeCasePreservingForcePlus(dec, uDec[:])
		if un >= 8 {
			if beh := inspectPeelAndMarkup(uDec[:un], peekPeelCues(uDec[:un])); beh != 0 {
				return beh
			}
		}
	}
	if bytes.IndexByte(dec, '\\') >= 0 && (containsMIMEFoldASCII(dec, `\u00`) || containsMIMEFoldASCII(dec, `\x`)) {
		var foldBuf [1536]byte
		fn := foldUnicodeHexEscapes(dec, foldBuf[:])
		if fn >= 8 && isPrintableUTF8Text(foldBuf[:fn]) {
			if beh := inspectPeelAndMarkup(foldBuf[:fn], peekPeelCues(foldBuf[:fn])); beh != 0 {
				return beh
			}
			if bytes.IndexByte(foldBuf[:fn], '"') >= 0 {
				rem := foldBuf[:fn]
				for checked := 0; len(rem) >= 14 && checked < 2; checked++ {
					q1 := bytes.IndexByte(rem, '"')
					if q1 < 0 || q1+13 >= len(rem) {
						break
					}
					after := rem[q1+1:]
					q2 := bytes.IndexByte(after, '"')
					if q2 < 0 {
						break
					}
					innerTok := after[:q2]
					if len(innerTok) >= 12 && len(innerTok) <= 1024 {
						if beh := tryDecodeSingleBase64Leaf(innerTok); beh != 0 {
							return beh
						}
					}
					rem = after[q2+1:]
				}
			}
		}
	}
	return 0
}

//go:noinline
func tryDecodeSingleBase64Leaf(tok []byte) HTTPBehavior {
	if len(tok) < 12 || len(tok) > 1024 {
		return 0
	}
	if eq := bytes.IndexByte(tok, '='); eq >= 0 {
		if len(tok)-eq > 2 {
			return 0
		}
		for k := eq; k < len(tok); k++ {
			if tok[k] != '=' {
				return 0
			}
		}
	}
	var decBuf [768]byte
	dn, ok := decodeBase64NoAlloc(decBuf[:], tok)
	if !ok || dn < 8 || !isPrintableUTF8Text(decBuf[:dn]) {
		return 0
	}
	return matchPeeledHighCertaintyExploit(decBuf[:dn])
}

func matchPeeledHighCertaintyExploit(p []byte) HTTPBehavior {
	return matchPeeledWithCues(p, peekPeelCues(p))
}

func matchPeeledWithCues(p []byte, cues peelCue) HTTPBehavior {
	if beh := matchPeeledCore(p, cues); beh != 0 {
		return beh
	}
	if mayFoldHTMLEntity(p, cues) {
		return matchPeeledEntityFolded(p)
	}
	return 0
}

const peeledEntityLimit = 1536

//go:noinline
func matchPeeledEntityFolded(p []byte) HTTPBehavior {
	var folded [peeledEntityLimit]byte
	if n, changed := foldHTMLNullAndEntities(p, folded[:]); changed && n > 0 {
		return matchPeeledCore(folded[:n], peekPeelCues(folded[:n]))
	}
	return 0
}

// A read-only SELECT over an intact derived table can carry a UNION
// inside that table. This only qualifies the extra peeled-view witness.
// The normal SQL model and the independent grammar still inspect it.
func nestedUnionProjection(b []byte) bool {
	b = trimASCIISpaceBytes(b)
	if !hasPrefixFoldASCII(b, "select ") || bytes.IndexAny(b, ";'\"/\\#=<>!") >= 0 || bytes.Contains(b, []byte("--")) {
		return false
	}
	i := indexFoldASCII(b, " from (select ")
	if i < 0 {
		return false
	}
	_, rest, ok := bytes.Cut(b[i+7:], []byte(")"))
	if !ok || bytes.IndexByte(b[:i+7], '(') != i+6 || containsMIMEFoldASCII(rest, "union") {
		return false
	}
	projection := b[i+7 : len(b)-len(rest)-1]
	return !bytes.ContainsAny(projection, "()") && containsAnyFold(projection, " union all select ", " union select ") && !hasForbiddenSQLErrSysToken(b)
}

// Only a lookup with an operand can be evaluated. In particular, rule
// definitions often contain just the lookup prefix as a search string.
func hasLookupTarget(b []byte) bool {
	const prefix = "${jndi:"
	for len(b) > len(prefix) {
		i := indexFoldASCII(b, prefix)
		if i < 0 {
			return false
		}
		b = b[i+len(prefix):]
		if len(b) > 0 && b[0] > ' ' && b[0] != '}' && b[0] != '"' && b[0] != '\'' {
			return true
		}
	}
	return false
}

func hasPHPAction(b []byte) bool {
	for len(b) > 5 {
		i := indexFoldASCII(b, "<?php")
		if i < 0 {
			return false
		}
		code, rest, _ := bytes.Cut(b[i+5:], []byte("?>"))
		b = rest
		if containsAnyFold(code, "eval(", "system(", "passthru(", "shell_exec(", "assert(", "exec(", "popen(", "proc_open(", "file_put_contents(", "call_user_func(") {
			return true
		}
		if containsAnyFold(code, "$_get", "$_post", "$_request", "$_cookie") &&
			containsAnyFold(code, "include $", "include($", "include_once $", "include_once($", "require $", "require($", "require_once $", "require_once($", "](", "] (", "echo $_", "print $_", "eval ", "system ", "assert ") {
			return true
		}
	}
	return false
}

// A semicolon elsewhere in a manifest or JS declaration does not run a
// shell. Bind the executable to a command boundary or an invocation.
func hasInterpreterInvocation(b []byte) bool {
	for _, name := range [...]string{"/bin/sh", "/bin/bash", "powershell"} {
		for off := 0; off < len(b); {
			i := indexFoldASCII(b[off:], name)
			if i < 0 {
				break
			}
			i += off
			off = i + len(name)
			if off < len(b) && isWordByte(b[off]) {
				continue
			}
			left := trimASCIISpaceBytes(b[:i])
			n := len(left)
			if n == 0 || shellCommandPosition(left) || left[n-1] == '`' || bytes.HasSuffix(left, []byte("$(")) {
				return true
			}
			if n > 96 {
				left = left[n-96:]
			}
			if bytes.HasSuffix(left, []byte(" -e")) || bytes.HasSuffix(left, []byte(" -exec")) ||
				containsAnyFold(left, "exec(", "system(", "popen(", "processbuilder(") {
				return true
			}
		}
	}
	return false
}

// Match the UNION on the current view. A quoted rule message can name
// the construct without executing it. Only remove the literal itself
// from this witness; anything after it is still eligible.
func hasUnionProjection(b []byte) bool {
	t := trimASCIISpaceBytes(b)
	rule := hasPrefixFoldASCII(t, "rule ") && t[len(t)-1] == '}' && containsMIMEFoldASCII(t, "strings:") && containsMIMEFoldASCII(t, "condition:")
	alert := hasPrefixFoldASCII(t, "alert ") && bytes.HasSuffix(t, []byte(";)")) && containsMIMEFoldASCII(t, " -> ") && containsMIMEFoldASCII(t, "content:")
	for len(t) >= 7 {
		i := indexFoldASCII(t, "union")
		if i < 0 {
			return false
		}
		after := t[i+5:]
		if hasPrefixFoldASCII(after, " select ") || hasPrefixFoldASCII(after, " all select ") || bytes.HasPrefix(after, []byte("/*")) {
			if !rule && !alert {
				return true
			}
			left := t[:i]
			quote := bytes.LastIndexByte(left, '"')
			end := bytes.IndexByte(after, '"')
			if quote < 1 || bytes.Count(left, []byte{'"'})%2 == 0 || end < 0 {
				return true
			}
			start := trimASCIISpaceBytes(left[:quote])
			if len(start) == 0 || start[len(start)-1] != '=' && start[len(start)-1] != ':' {
				return true
			}
			after = after[end+1:]
		}
		t = after
	}
	return false
}

// Require prose paragraphs on both sides of a quoted example. A label,
// line break, or an executable suffix appended to a document cannot
// establish that context.
func hasExplanatoryParagraph(b []byte) bool {
	for len(b) > 0 {
		line, rest, ok := bytes.Cut(b, []byte{'\n'})
		b = rest
		if !ok {
			return false
		}
		line = trimASCIISpaceBytes(line)
		if len(line) < 80 || line[len(line)-1] != '.' {
			continue
		}
		words := 0
		for i, c := range line {
			if isASCIILetter(c) && (i == 0 || line[i-1] == ' ') {
				words++
			}
		}
		if words >= 16 {
			return true
		}
	}
	return false
}

func hasQuotedSQLComparison(b []byte) bool {
	for _, test := range [...]string{" or 1=1", " and 1=2", " or '1'='1", " and '1'='2"} {
		for off := 0; off < len(b); {
			i := indexFoldASCII(b[off:], test)
			if i < 0 {
				break
			}
			i += off
			off = i + len(test)
			before := trimASCIISpaceBytes(b[:i])
			if n := len(before); n == 0 || before[n-1] != '\'' && before[n-1] != '"' && before[n-1] != ')' {
				continue
			}
			if !hasExplanatoryParagraph(before) || !hasExplanatoryParagraph(b[off:]) {
				return true
			}
		}
	}
	return false
}

func matchPeeledCore(p []byte, cues peelCue) HTTPBehavior {
	// Expression interpolation and template directives.
	if bytes.IndexByte(p, '{') >= 0 {
		if idx := bytes.Index(p, []byte("{{")); idx >= 0 {
			if end := bytes.Index(p[idx+2:], []byte("}}")); end >= 3 && end <= 128 {
				expr := trimASCIISpaceBytes(p[idx+2 : idx+2+end])
				if isArithmeticTemplateProbe(expr) ||
					containsAnyFold(expr, "__class__", "__globals__", "__builtins__", "__mro__", "getruntime", "cycler", "lipsum", "self.", "config.") {
					return HTTPBehaviorTemplateProbe
				}
			}
		}
		if idx := bytes.Index(p, []byte("#{")); idx >= 0 {
			if end := bytes.IndexByte(p[idx+2:], '}'); end >= 3 && end <= 128 {
				expr := trimASCIISpaceBytes(p[idx+2 : idx+2+end])
				if isArithmeticTemplateProbe(expr) || containsAnyFold(expr, "t(java.lang.", "getruntime", "processbuilder") {
					return HTTPBehaviorTemplateProbe
				}
			}
		}
	}
	if cues&cueTag != 0 && containsMIMEFoldASCII(p, "<#assign") &&
		containsAnyFold(p, "?new()", "freemarker.template.utility.execute", "objectconstructor") {
		return HTTPBehaviorTemplateProbe
	}
	if cues&cueVM != 0 {
		if hasLookupTarget(p) || containsMIMEFoldASCII(p, "@java.lang.system@") ||
			containsMIMEFoldASCII(p, "@java.lang.runtime@") ||
			(bytes.Contains(p, []byte("%{")) && containsAnyFold(p, "#context", "@ognl.", "processbuilder")) {
			return HTTPBehaviorTemplateProbe
		}
	}
	if cues&cueTag != 0 {
		if containsMIMEFoldASCII(p, "<!--#exec ") && containsAnyFold(p, "cmd=", "cgi=") {
			return HTTPBehaviorCommand
		}
		if containsMIMEFoldASCII(p, "<!--#include ") && containsAnyFold(p, "file=", "virtual=") {
			return HTTPBehaviorSystemPath
		}
		if hasPHPAction(p) {
			return HTTPBehaviorServerScript
		}
		if containsMIMEFoldASCII(p, "<!entity") && (containsMIMEFoldASCII(p, "system ") || containsMIMEFoldASCII(p, "file://")) {
			return HTTPBehaviorExternalEntity
		}
	}
	if cues&cueEmbed != 0 && matchActiveEmbedTags(p) {
		return HTTPBehaviorActiveMarkup
	}

	if cues&cueAction != 0 && hasHTMLEventSink(p) {
		return HTTPBehaviorActiveMarkup
	}
	if cues&cueScript != 0 && cues&cueAction != 0 && (containsMIMEFoldASCII(p, "javascript:") || containsMIMEFoldASCII(p, "vbscript:")) && scriptAction(p) {
		return HTTPBehaviorActiveMarkup
	}
	if cues&cueAction != 0 && len(p) > 1 && (p[0] == '"' || p[0] == '\'') && (bytes.Contains(p, []byte("\")")) || bytes.Contains(p, []byte("')"))) && scriptAction(p[1:]) {
		return HTTPBehaviorActiveMarkup
	}
	if cues&cueScript != 0 && (containsMIMEFoldASCII(p, `"/onerror=`) || containsMIMEFoldASCII(p, `'/onerror=`)) &&
		containsAnyFold(p, "&lpar;", "&#", "alert", "prompt", "confirm") {
		return HTTPBehaviorActiveMarkup
	}

	// Path Traversal, Sensitive System Paths, and Windows UNC Admin Shares
	if cues&cuePath != 0 {
		if bytes.Contains(p, []byte("../../../")) || bytes.Contains(p, []byte(`..\..\`)) ||
			((bytes.Contains(p, []byte("../")) || bytes.Contains(p, []byte(`..\`))) &&
				containsAnyFold(p, "etc/passwd", "etc/shadow", "web-inf/web.xml", "win.ini", "boot.ini", "ntuser.dat")) ||
			eqFoldASCII(trimASCIISpaceBytes(p), "/etc/passwd") || eqFoldASCII(trimASCIISpaceBytes(p), "/etc/shadow") ||
			containsMIMEFoldASCII(p, "/etc/passwd\x00") || containsMIMEFoldASCII(p, "/web-inf/web.xml") {
			return HTTPBehaviorSystemPath
		}
		if bytes.HasPrefix(trimASCIISpaceBytes(p), []byte(`\\`)) && bytes.Contains(p, []byte(`$\`)) &&
			containsAnyFold(p, "ntuser.dat", `users\`, `\windows\`, "boot.ini", "win.ini") {
			return HTTPBehaviorSystemPath
		}
	}
	// OS Command Execution
	if cues&cueShell != 0 && bytes.IndexAny(p, "|;&`$") >= 0 {
		if containsMIMEFoldASCII(p, "whoami") && separatedCommand(p, "whoami") || hasInterpreterInvocation(p) || containsAnyFold(p,
			"cmd.exe /c", "cat /etc/passwd", "xp_cmdshell",
			"getent hosts", "getent+hosts", ";wget http", "|wget http", ";curl http", "|curl http",
			"&& ls /etc", "; ls /etc", "| ls /etc") {
			return HTTPBehaviorCommand
		}
		if containsMIMEFoldASCII(p, "$ifs") &&
			containsAnyFold(p, "getent", "echo", "cat", "curl", "wget", "whoami", "$((") {
			return HTTPBehaviorCommand
		}
		if containsMIMEFoldASCII(p, "set /a ") && bytes.IndexByte(p, '*') >= 0 {
			return HTTPBehaviorCommand
		}
	}
	if matchBacktickCmd(p) || shellSubstitution(p) {
		return HTTPBehaviorCommand
	}

	// SQL injection
	if cues&cueUnion != 0 && hasUnionProjection(p) &&
		(bytes.IndexAny(p, "',()") >= 0 || containsAnyFold(p, " from ", "null", "1,2")) && !nestedUnionProjection(p) {
		return HTTPBehaviorSQL
	}
	if cues&cueSQL != 0 {
		if containsMIMEFoldASCII(p, "from(select(sleep(") ||
			((containsMIMEFoldASCII(p, "json_extract(") || containsMIMEFoldASCII(p, "json_depth(")) &&
				containsAnyFold(p, " and ", " or ") && (bytes.IndexByte(p, '=') >= 0 || bytes.Contains(p, []byte("!=")))) ||
			(containsMIMEFoldASCII(p, "declare @") && containsAnyFold(p, "select @", "master.sys.", "system_user")) {
			return HTTPBehaviorSQL
		}
	}
	// A complete numeric scalar can contain tabs or block comments
	// instead of the literal spaces used by the cue dictionary.
	if len(p) >= 8 && (jsonDigit(p[0]) || cues&cuePredicate != 0) && decodedNumericSQL(trimASCIISpaceBytes(p), true) {
		return HTTPBehaviorSQL
	}
	if cues&cuePredicate != 0 {
		if (bytes.IndexAny(p, "'\"") >= 0 && (hasQuotedSQLComparison(p) || containsAnyFold(p, "waitfor delay", "pg_sleep(", "benchmark(", "extractvalue("))) ||
			(bytes.Contains(p, []byte(") #")) && containsAnyFold(p, "\nor ", " or ")) {
			return HTTPBehaviorSQL
		}
	}
	// NoSQL / LDAP Injection
	if beh := matchKnownDatabaseSyntax(p, cues); beh != 0 {
		return beh
	}

	// Mail / Protocol CRLF Injection (SMTP / IMAP line-start commands)
	if cues&cueMail != 0 && bytes.IndexByte(p, '\n') >= 0 && hasMailCRLFCommand(p) {
		return HTTPBehaviorSmuggling
	}

	return 0
}

func hasMailCRLFCommand(p []byte) bool {
	if containsAnyFold(p, "\nrcpt to:", "\nmail from:", "\nvrfy ", "\nexpn ") {
		return true
	}
	if bytes.Contains(p, []byte("\nquit\r")) || bytes.Contains(p, []byte("\nquit\n")) ||
		bytes.Contains(p, []byte("\nQUIT\r")) || bytes.Contains(p, []byte("\nQUIT\n")) {
		return true
	}
	if containsMIMEFoldASCII(p, "capability") && containsMIMEFoldASCII(p, "fetch ") {
		return true
	}
	return false
}

func isArithmeticTemplateProbe(expr []byte) bool {
	star := bytes.IndexByte(expr, '*')
	if star < 2 || star+2 >= len(expr) {
		return false
	}
	left := trimASCIISpaceBytes(expr[:star])
	right := trimASCIISpaceBytes(expr[star+1:])
	if len(left) < 2 || len(left) > 10 || len(right) < 2 || len(right) > 10 {
		return false
	}
	for i := 0; i < len(left); i++ {
		if left[i] < '0' || left[i] > '9' {
			return false
		}
	}
	for i := 0; i < len(right); i++ {
		if right[i] < '0' || right[i] > '9' {
			return false
		}
	}
	return true
}
