//go:build minirehs_regions

package secvec

import "bytes"

var b64Lut = func() [256]uint8 {
	var t [256]uint8
	for i := range t {
		t[i] = 0xff
	}
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	for i := 0; i < len(alpha); i++ {
		t[alpha[i]] = uint8(i)
	}
	t['-'] = 62
	t['_'] = 63
	return t
}()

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
		v0, v1, v2, v3 := b64Lut[src[si]], b64Lut[src[si+1]], b64Lut[src[si+2]], b64Lut[src[si+3]]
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
		v0, v1 := b64Lut[src[si]], b64Lut[src[si+1]]
		if (v0|v1)&0xc0 != 0 || di+1 > len(dst) {
			return 0, false
		}
		dst[di] = (v0 << 2) | (v1 >> 4)
		di++
	} else if rem == 3 {
		v0, v1, v2 := b64Lut[src[si]], b64Lut[src[si+1]], b64Lut[src[si+2]]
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
func inspectHTTPObfuscatedParameter(rawSlice, normSlice []byte, hasNorm bool, rawMask, viewMask *[4]uint64, f httpParamRef, meta *httpFieldMeta, v *PVec2x) HTTPBehavior {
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
			if len(uaView) > 0 && len(uaView) <= 1024 && isOffensiveScannerUA(uaView, v) {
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
			if hasCRLFHeaderSplit(view) {
				return HTTPBehaviorSmuggling
			}
		}
		if ((viewMask[0]&jsMarkupMask0 != 0) || (viewMask[1]&jsMarkupMask1 != 0)) &&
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
	if (f.loc == LocQuery || f.loc == LocBody || f.loc == LocCookie) &&
		((viewMask[0]&jsMarkupMask0 != 0) || (viewMask[1]&jsMarkupMask1 != 0)) {
		if beh := matchObfuscatedJSMarkupMasked(view, viewMask); beh != 0 {
			return beh
		}
	}

	// 4. Query & Body parameter chains and multi-layer \u00HH / %XX / Base64 scalar peeling.
	if f.loc == LocQuery || f.loc == LocBody {
		if (viewMask[0]&directMask0 != 0) || (viewMask[1]&directMask1 != 0) {
			if beh := matchDirectParameterExploitMasked(view, viewMask); beh != 0 {
				return beh
			}
		}
		if meta.component == httpValueOnly && len(rawSlice) >= 12 {
			hasSlash := maskHas(rawMask, '\\')
			hasPct := maskHas(rawMask, '%')
			hasQuote := maskHas(rawMask, '"')
			if hasSlash || hasQuote || isPureBase64Mask(rawMask) {
				if beh := peelHTTPParameterPayloadCold(rawSlice, hasSlash, hasPct, hasQuote); beh != 0 {
					return beh
				}
			} else if hasPct {
				if !hasNorm || isPureBase64Mask(viewMask) || (viewMask[0]&peeledTriggerMask0 != 0) || (viewMask[1]&peeledTriggerMask1 != 0) {
					if beh := peelHTTPParameterPayloadCold(rawSlice, false, true, false); beh != 0 {
						return beh
					}
				}
			}
		}
	}
	return 0
}

func isOffensiveScannerUA(ua []byte, v *PVec2x) bool {
	if v[DimReconScannerSignal] >= 0.70 {
		return true
	}
	return containsAnyFold(ua,
		"openvas-vt", "openvasvt", "openvas/", "; openvas)",
		"fuzz faster u fool",
		"nuclei - ", "nuclei/",
		"sqlmap/", "nikto/",
		"_sql_injection.nasl", ".nasl'",
	)
}

//go:noinline
func inspectLargeFieldTailsCold(rawSlice, normSlice []byte, hasNorm bool) HTTPBehavior {
	tail := rawSlice[len(rawSlice)-min(len(rawSlice), 2048):]
	if beh := inspectLargeFieldTail(tail); beh != 0 {
		return beh
	}
	if hasNorm && len(normSlice) > 0 {
		nt := normSlice[len(normSlice)-min(len(normSlice), 2048):]
		if beh := inspectLargeFieldTail(nt); beh != 0 {
			return beh
		}
	}
	return 0
}

func inspectLargeFieldTail(tail []byte) HTTPBehavior {
	if len(tail) == 0 {
		return 0
	}
	if beh := matchPeeledHighCertaintyExploit(tail); beh != 0 {
		return beh
	}
	if beh := matchObfuscatedJSMarkup(tail); beh != 0 {
		return beh
	}
	if bytes.IndexByte(tail, '%') >= 0 || bytes.IndexByte(tail, '+') >= 0 {
		var dec [2048]byte
		n := urlDecodeCasePreservingForcePlus(tail, dec[:])
		if n > 0 {
			d := dec[:n]
			if beh := matchPeeledHighCertaintyExploit(d); beh != 0 {
				return beh
			}
			if beh := matchObfuscatedJSMarkup(d); beh != 0 {
				return beh
			}
			if beh := matchDirectParameterExploit(d); beh != 0 {
				return beh
			}
		}
	}
	return matchDirectParameterExploit(tail)
}

//go:noinline
func peelURLPathBase64(rawPath []byte) HTTPBehavior {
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

// foldHTMLNullAndEntities strips embedded NUL bytes and decodes HTML numeric entities
// (decimal &#0*DDD;?, hex &#x0*HH;?) and common active named entities (&lpar;, &rpar;,
// &colon;, &lt;, &gt;, &quot;, &apos;, &tab;, &newline;) into dst on the stack.
func foldHTMLNullAndEntities(src, dst []byte) (int, bool) {
	if bytes.IndexByte(src, 0) < 0 && bytes.IndexByte(src, '&') < 0 {
		return 0, false
	}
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
	if maskHas(m, '=') && hasHTMLEventSink(b) {
		return HTTPBehaviorActiveMarkup
	}
	if maskHas(m, '<') && matchActiveEmbedTags(b) {
		return HTTPBehaviorActiveMarkup
	}
	if maskHas(m, '=') && (maskHas(m, '"') || maskHas(m, '\'')) && maskHas(m, '/') &&
		(maskHas(m, '&') || maskHas(m, '(')) {
		if (containsMIMEFoldASCII(b, `"/onerror="`) || containsMIMEFoldASCII(b, `'/onerror='`) || containsMIMEFoldASCII(b, `"/onload="`)) &&
			(containsMIMEFoldASCII(b, "&lpar;") || containsMIMEFoldASCII(b, "&#") || bytes.IndexByte(b, '(') >= 0) {
			return HTTPBehaviorActiveMarkup
		}
	}
	if maskHas(m, 0) || maskHas(m, '&') {
		return matchObfuscatedJSMarkupEntityFolded(b)
	}
	return 0
}

func matchObfuscatedJSMarkup(b []byte) HTTPBehavior {
	if beh := matchObfuscatedJSMarkupCore(b); beh != 0 {
		return beh
	}
	if bytes.IndexByte(b, 0) >= 0 || bytes.IndexByte(b, '&') >= 0 {
		return matchObfuscatedJSMarkupEntityFolded(b)
	}
	return 0
}

//go:noinline
func matchObfuscatedJSMarkupEntityFolded(b []byte) HTTPBehavior {
	var folded [2048]byte
	if n, changed := foldHTMLNullAndEntities(b, folded[:]); changed && n > 0 {
		if beh := matchObfuscatedJSMarkupCore(folded[:n]); beh != 0 {
			return beh
		}
		if beh := matchPeeledHighCertaintyExploitCore(folded[:n]); beh != 0 {
			return beh
		}
	}
	return 0
}

//go:noinline
func matchFoldedJSGlobalBracket(b []byte) bool {
	if bytes.IndexByte(b, '\\') >= 0 || bytes.IndexByte(b, '+') >= 0 ||
		bytes.Contains(b, []byte("/*")) || containsMIMEFoldASCII(b, ".source") {
		var folded [2048]byte
		fn := foldJSObfuscation(b, folded[:])
		return fn > 0 && hasJSGlobalBracketSink(folded[:fn])
	}
	return hasJSGlobalBracketSink(b)
}

func matchActiveEmbedTags(b []byte) bool {
	if containsMIMEFoldASCII(b, "<script") && (containsMIMEFoldASCII(b, "src=") || bytes.IndexByte(b, '>') >= 0) {
		return true
	}
	if containsMIMEFoldASCII(b, "<object") && containsMIMEFoldASCII(b, "text/html") && containsMIMEFoldASCII(b, "<param") {
		return true
	}
	if containsMIMEFoldASCII(b, "<embed") && (containsMIMEFoldASCII(b, "code=http") || containsMIMEFoldASCII(b, "src=http")) {
		return true
	}
	if containsMIMEFoldASCII(b, "<svg") && containsMIMEFoldASCII(b, "<use") && containsMIMEFoldASCII(b, "data:image/svg+xml;base64,") {
		return true
	}
	if containsMIMEFoldASCII(b, "<body") && containsMIMEFoldASCII(b, "background=") && containsMIMEFoldASCII(b, "<table") {
		return true
	}
	return false
}

func matchObfuscatedJSMarkupCore(b []byte) HTTPBehavior {
	if bytes.IndexByte(b, '[') >= 0 && bytes.IndexByte(b, '(') >= 0 {
		if (bytes.Contains(b, []byte("(+{}+[])")) || bytes.Contains(b, []byte("(![]+[])"))) &&
			(bytes.Contains(b, []byte("[+!![]]")) || bytes.Contains(b, []byte("[+!+[]]")) || bytes.Contains(b, []byte("[!![]]"))) {
			return HTTPBehaviorActiveMarkup
		}
		if matchFoldedJSGlobalBracket(b) {
			return HTTPBehaviorActiveMarkup
		}
	}
	if bytes.IndexByte(b, '=') >= 0 && hasHTMLEventSink(b) {
		return HTTPBehaviorActiveMarkup
	}
	if bytes.IndexByte(b, '<') >= 0 && matchActiveEmbedTags(b) {
		return HTTPBehaviorActiveMarkup
	}
	if (containsMIMEFoldASCII(b, `"/onerror="`) || containsMIMEFoldASCII(b, `'/onerror='`) || containsMIMEFoldASCII(b, `"/onload="`)) &&
		(containsMIMEFoldASCII(b, "&lpar;") || containsMIMEFoldASCII(b, "&#") || bytes.IndexByte(b, '(') >= 0) {
		return HTTPBehaviorActiveMarkup
	}
	return 0
}

// hasHTMLEventSink detects an HTML event-handler attribute (`\bon[a-z]{3,20}\s*=`)
// paired with a JavaScript execution cue (`alert`, `prompt`, `confirm`, `eval`,
// `window.`, `document.`, `location`, `throw`, `atob`, `fetch(`).
func hasHTMLEventSink(b []byte) bool {
	if len(b) < 10 {
		return false
	}
	// Quick check for 'o'/'O' followed by 'n'/'N' before doing any keyword scan
	foundOn := false
	for i := 0; i+6 < len(b); i++ {
		if (b[i]|0x20) == 'o' && (b[i+1]|0x20) == 'n' {
			if i == 0 || b[i-1] == ' ' || b[i-1] == '\t' || b[i-1] == '\n' || b[i-1] == '\r' ||
				b[i-1] == '<' || b[i-1] == '/' || b[i-1] == '"' || b[i-1] == '\'' || b[i-1] == '+' {
				j := i + 2
				for j < len(b) && j-i-2 < 22 && isASCIILetter(b[j]) {
					j++
				}
				nameLen := j - i - 2
				if nameLen >= 3 && nameLen <= 20 && !(nameLen >= 4 && eqFoldASCII(b[i:i+4], "only")) {
					k := j
					for k < len(b) && (b[k] == ' ' || b[k] == '\t') {
						k++
					}
					if k < len(b) && b[k] == '=' {
						foundOn = true
						rest := b[k+1:]
						if bytes.IndexAny(rest, "(`{") >= 0 || containsAnyFold(rest, "alert", "prompt", "confirm", "eval", "window.", "document.", "location", "throw", "atob") {
							if containsAnyFold(b, "alert", "prompt", "confirm", "eval", "window.", "document.", "location", "throw/", "atob(", "fetch(") {
								return true
							}
						}
					}
				}
			}
		}
	}
	_ = foundOn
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
	for i := 0; i < len(b); i++ {
		if b[i] != '[' || i < 3 || i+6 >= len(b) {
			continue
		}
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
	if maskHas(m, '|') || maskHas(m, ';') || maskHas(m, '&') {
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
	// Struts2 / OGNL parameter expressions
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
	if matchBacktickCmd(b) || matchShellSeparatorCmd(b) {
		return HTTPBehaviorCommand
	}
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
	return matchNoSQLOrLDAP(b)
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
			(eqFoldASCII(inner, "id") && (bytes.Contains(b, []byte("--exec=")) || bytes.IndexAny(b, ";|&") >= 0)))
}

func matchShellSeparatorCmd(b []byte) bool {
	if bytes.IndexAny(b, "|;&") < 0 {
		return false
	}
	if (containsMIMEFoldASCII(b, "| whoami") || containsMIMEFoldASCII(b, "|whoami") ||
		containsMIMEFoldASCII(b, "; whoami") || containsMIMEFoldASCII(b, ";whoami") ||
		containsMIMEFoldASCII(b, "&& whoami") || containsMIMEFoldASCII(b, "|| whoami")) &&
		!containsMIMEFoldASCII(b, "echo ") {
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

func matchNoSQLOrLDAPMasked(b []byte, m *[4]uint64) HTTPBehavior {
	if maskHas(m, '$') {
		if maskHas(m, ':') {
			if containsMIMEFoldASCII(b, "$where") &&
				(maskHas(m, '\'') || maskHas(m, '"') || containsMIMEFoldASCII(b, "function") || bytes.Contains(b, []byte("=="))) {
				return HTTPBehaviorSQL
			}
			if (maskHas(m, '[') || maskHas(m, '{')) && (maskHas(m, '\'') || maskHas(m, ',') || maskHas(m, '"')) &&
				containsAnyFold(b, "$or:", "$ne:", "$gt:", "$gte:", "$lt:", "$lte:", "$regex:") {
				return HTTPBehaviorSQL
			}
		}
	}
	if maskHas(m, '.') && maskHas(m, '(') {
		if containsMIMEFoldASCII(b, "db.") &&
			containsAnyFold(b, ".insert(", ".find(", ".update(", ".remove(", ".drop(", ".deleteone(", ".deletemany(") {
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
		if (bytes.Contains(b, []byte("(&(")) || bytes.Contains(b, []byte("(|("))) &&
			bytes.Contains(b, []byte(")(")) {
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

func matchNoSQLOrLDAP(b []byte) HTTPBehavior {
	if containsMIMEFoldASCII(b, "$where") && bytes.IndexByte(b, ':') >= 0 &&
		(bytes.IndexAny(b, "'\"") >= 0 || containsMIMEFoldASCII(b, "function") || bytes.Contains(b, []byte("=="))) {
		return HTTPBehaviorSQL
	}
	if containsAnyFold(b, "$or:", "$ne:", "$gt:", "$gte:", "$lt:", "$lte:", "$regex:") &&
		(bytes.IndexAny(b, "[{") >= 0) && (bytes.IndexAny(b, "',\"") >= 0) {
		return HTTPBehaviorSQL
	}
	if containsMIMEFoldASCII(b, "db.") &&
		containsAnyFold(b, ".insert(", ".find(", ".update(", ".remove(", ".drop(", ".deleteone(", ".deletemany(") {
		return HTTPBehaviorSQL
	}
	if containsMIMEFoldASCII(b, "new date()") && containsMIMEFoldASCII(b, "while(") &&
		containsAnyFold(b, "-date", "curdate") {
		return HTTPBehaviorSQL
	}
	if (bytes.Contains(b, []byte("(&(")) || bytes.Contains(b, []byte("(|("))) &&
		bytes.Contains(b, []byte(")(")) && bytes.IndexByte(b, '=') >= 0 && bytes.IndexByte(b, ')') >= 0 {
		return HTTPBehaviorSQL
	}
	if bytes.Contains(b, []byte(":2.5.13.")) && bytes.Contains(b, []byte(":=")) {
		return HTTPBehaviorSQL
	}
	return 0
}

// peelHTTPParameterPayloadCold peels \u00HH / \xHH JSON escapes, URL-decodes while preserving
// ASCII case, and peels strictly formatted Base64 scalar tokens on the stack.
//
//go:noinline
func peelHTTPParameterPayloadCold(b []byte, hasSlash, hasPct, hasQuote bool) HTTPBehavior {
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
	plusAsSpace := bytes.IndexByte(src, '%') >= 0 && (bytes.Contains(src, []byte("%22")) || bytes.Contains(src, []byte("%3A")) ||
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
	plusAsSpace := bytes.IndexByte(src, '%') >= 0 && (bytes.Contains(src, []byte("%22")) || bytes.Contains(src, []byte("%3A")) ||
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
	if hasPrefixFoldASCII(tok, "eyJ") && bytes.IndexByte(tok, '.') > 0 {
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
	if beh := matchPeeledHighCertaintyExploit(dec); beh != 0 {
		return beh
	}
	if beh := matchObfuscatedJSMarkup(dec); beh != 0 {
		return beh
	}
	if bytes.IndexByte(dec, '%') >= 0 {
		var uDec [1536]byte
		un := urlDecodeCasePreservingForcePlus(dec, uDec[:])
		if un >= 8 {
			if beh := matchPeeledHighCertaintyExploit(uDec[:un]); beh != 0 {
				return beh
			}
			if beh := matchObfuscatedJSMarkup(uDec[:un]); beh != 0 {
				return beh
			}
		}
	}
	if bytes.IndexByte(dec, '\\') >= 0 && (containsMIMEFoldASCII(dec, `\u00`) || containsMIMEFoldASCII(dec, `\x`)) {
		var foldBuf [1536]byte
		fn := foldUnicodeHexEscapes(dec, foldBuf[:])
		if fn >= 8 && isPrintableUTF8Text(foldBuf[:fn]) {
			if beh := matchPeeledHighCertaintyExploit(foldBuf[:fn]); beh != 0 {
				return beh
			}
			if beh := matchObfuscatedJSMarkup(foldBuf[:fn]); beh != 0 {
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
	if beh := matchPeeledHighCertaintyExploitCore(p); beh != 0 {
		return beh
	}
	if bytes.IndexByte(p, 0) >= 0 || bytes.IndexByte(p, '&') >= 0 {
		return matchPeeledEntityFolded(p)
	}
	return 0
}

//go:noinline
func matchPeeledEntityFolded(p []byte) HTTPBehavior {
	var folded [1536]byte
	if n, changed := foldHTMLNullAndEntities(p, folded[:]); changed && n > 0 {
		return matchPeeledHighCertaintyExploitCore(folded[:n])
	}
	return 0
}

func matchPeeledHighCertaintyExploitCore(p []byte) HTTPBehavior {
	// 1. SSTI / EL / OGNL / JNDI / FreeMarker / SSI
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
	if bytes.IndexByte(p, '<') >= 0 && containsMIMEFoldASCII(p, "<#assign") &&
		containsAnyFold(p, "?new()", "freemarker.template.utility.execute", "objectconstructor") {
		return HTTPBehaviorTemplateProbe
	}
	if containsMIMEFoldASCII(p, "${jndi:") || containsMIMEFoldASCII(p, "@java.lang.system@") ||
		containsMIMEFoldASCII(p, "@java.lang.runtime@") ||
		(bytes.Contains(p, []byte("%{")) && containsAnyFold(p, "#context", "@ognl.", "processbuilder")) {
		return HTTPBehaviorTemplateProbe
	}
	if bytes.IndexByte(p, '<') >= 0 {
		if containsMIMEFoldASCII(p, "<!--#exec ") && containsAnyFold(p, "cmd=", "cgi=") {
			return HTTPBehaviorCommand
		}
		if containsMIMEFoldASCII(p, "<!--#include ") && containsAnyFold(p, "file=", "virtual=") {
			return HTTPBehaviorSystemPath
		}
		if containsMIMEFoldASCII(p, "<?php") &&
			containsAnyFold(p, "$_get", "$_post", "$_request", "$_cookie", "eval(", "system(", "passthru(", "shell_exec(", "assert(") {
			return HTTPBehaviorServerScript
		}
		if containsMIMEFoldASCII(p, "<!entity") && (containsMIMEFoldASCII(p, "system ") || containsMIMEFoldASCII(p, "file://")) {
			return HTTPBehaviorExternalEntity
		}
		if containsMIMEFoldASCII(p, "<script") || containsMIMEFoldASCII(p, "<iframe") ||
			(containsMIMEFoldASCII(p, "<svg") && containsAnyFold(p, "onload", "onerror", "onmouseover", "onfocus", "<script", "javascript:")) ||
			(containsMIMEFoldASCII(p, "<img") && containsAnyFold(p, "onerror", "onload", "javascript:")) ||
			(containsMIMEFoldASCII(p, "<meta") && containsMIMEFoldASCII(p, "http-equiv") && containsAnyFold(p, "url=", "&#")) ||
			(containsMIMEFoldASCII(p, "<body") && containsMIMEFoldASCII(p, "onload")) {
			return HTTPBehaviorActiveMarkup
		}
	}
	if bytes.IndexByte(p, '=') >= 0 && hasHTMLEventSink(p) {
		return HTTPBehaviorActiveMarkup
	}
	if (containsMIMEFoldASCII(p, "javascript:") || containsMIMEFoldASCII(p, "vbscript:")) &&
		containsAnyFold(p, "alert(", "prompt(", "confirm(", "eval(", "document.", "window.", "fetch(") {
		return HTTPBehaviorActiveMarkup
	}
	if (bytes.Contains(p, []byte(`")`)) || bytes.Contains(p, []byte(`')`))) &&
		containsAnyFold(p, "alert(", "prompt(", "confirm(", "eval(", "document.domain", "document.cookie", "window.location") {
		return HTTPBehaviorActiveMarkup
	}
	if (containsMIMEFoldASCII(p, `"/onerror=`) || containsMIMEFoldASCII(p, `'/onerror=`)) &&
		containsAnyFold(p, "&lpar;", "&#", "alert", "prompt", "confirm") {
		return HTTPBehaviorActiveMarkup
	}

	// 4. Path Traversal, Sensitive System Paths, and Windows UNC Admin Shares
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

	// 5. OS Command Execution
	if bytes.IndexAny(p, "|;&`$") >= 0 {
		if containsAnyFold(p, "|| whoami", "&& whoami", "; whoami", "| whoami", ";whoami", "|whoami",
			"/bin/sh", "/bin/bash", "cmd.exe /c", "powershell ", "cat /etc/passwd", "xp_cmdshell",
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
		if (bytes.Contains(p, []byte("$(")) || bytes.IndexByte(p, '`') >= 0) &&
			containsAnyFold(p, "whoami", "uname ", "curl ", "wget ", "nslookup ", "ping -c ", "printf ") {
			return HTTPBehaviorCommand
		}
	}

	// 6. SQL Injection
	if containsAnyFold(p, "union select ", "union all select ", "union/*") &&
		(bytes.IndexAny(p, "',()") >= 0 || containsAnyFold(p, " from ", "null", "1,2")) {
		return HTTPBehaviorSQL
	}
	if containsMIMEFoldASCII(p, "from(select(sleep(") ||
		((containsMIMEFoldASCII(p, "json_extract(") || containsMIMEFoldASCII(p, "json_depth(")) &&
			containsAnyFold(p, " and ", " or ") && (bytes.IndexByte(p, '=') >= 0 || bytes.Contains(bOrEmpty(p), []byte("!=")))) ||
		(containsMIMEFoldASCII(p, "declare @") && containsAnyFold(p, "select @", "master.sys.", "system_user")) {
		return HTTPBehaviorSQL
	}
	if (bytes.IndexAny(p, "'\"") >= 0 && containsAnyFold(p, " or 1=1", " and 1=2", " or '1'='1", " and '1'='2", "waitfor delay", "pg_sleep(", "benchmark(", "extractvalue(")) ||
		(bytes.Contains(p, []byte(") #")) && containsAnyFold(p, "\nor ", " or ")) {
		return HTTPBehaviorSQL
	}
	tp := trimASCIISpaceBytes(p)
	if len(tp) >= 9 && len(tp) <= 32 && tp[0] >= '0' && tp[0] <= '9' &&
		(containsMIMEFoldASCII(tp, " and 1=2") || containsMIMEFoldASCII(tp, " and 1=1") || containsMIMEFoldASCII(tp, " or 1=1")) {
		return HTTPBehaviorSQL
	}

	// 7. NoSQL / LDAP Injection
	if beh := matchNoSQLOrLDAP(p); beh != 0 {
		return beh
	}

	// 8. Mail / Protocol CRLF Injection (SMTP / IMAP line-start commands)
	if bytes.IndexByte(p, '\n') >= 0 && hasMailCRLFCommand(p) {
		return HTTPBehaviorSmuggling
	}

	return 0
}

func bOrEmpty(p []byte) []byte { return p }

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
