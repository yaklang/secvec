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

// decodeBase64NoAlloc decodes standard or URL-safe Base64 (with or without '=' padding)
// directly into dst without escaping dst or src to the heap.
func decodeBase64NoAlloc(dst, src []byte) (int, bool) {
	n := len(src)
	for n > 0 && src[n-1] == '=' {
		n--
	}
	if n < 12 || n%4 == 1 {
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
// are inactive. It never allocates on the heap and never runs on fenced documents.
func inspectHTTPObfuscatedParameter(rawSlice, normSlice []byte, hasNorm bool, f httpParamRef, meta *httpFieldMeta, v *PVec2x) HTTPBehavior {
	if meta.filename || meta.truncated ||
		v[Dim2xSuppressSourceCode] >= .50 || v[Dim2xSuppressMinifiedJS] >= .50 || v[Dim2xSuppressArticleHTML] >= .50 {
		return 0
	}
	view := rawSlice
	if hasNorm && len(normSlice) > 0 {
		view = normSlice
	}
	if len(view) == 0 || len(view) > 4096 {
		return 0
	}

	// 1. URL path CRLF header splitting (e.g. GET /path/%0D%0AX-Header:val HTTP/1.1)
	if f.loc == LocPath {
		if hasCRLFHeaderSplit(view) {
			return HTTPBehaviorSmuggling
		}
		return 0
	}

	// 2. Obfuscated JS global bracket calls, JSFuck, and active markup evasions
	if f.loc == LocQuery || f.loc == LocBody || f.loc == LocCookie {
		if beh := matchObfuscatedJSMarkup(view); beh != 0 {
			return beh
		}
	}

	// 3. Query & Body parameter chains and strict Base64 / JSON-\u00HH scalar payload peeling
	if f.loc == LocQuery || f.loc == LocBody {
		if beh := matchDirectParameterExploit(view); beh != 0 {
			return beh
		}
		if meta.component == httpValueOnly {
			if beh := peelHTTPParameterPayload(rawSlice); beh != 0 {
				return beh
			}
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

func matchObfuscatedJSMarkup(b []byte) HTTPBehavior {
	// JSFuck coercion chains: (+{}+[])[+!![]] or (![]+[])[+!+[]]
	if (bytes.Contains(b, []byte("(+{}+[])")) || bytes.Contains(b, []byte("(![]+[])"))) &&
		(bytes.Contains(b, []byte("[+!![]]")) || bytes.Contains(b, []byte("[+!+[]]")) || bytes.Contains(b, []byte("[!![]]"))) {
		return HTTPBehaviorActiveMarkup
	}

	// Folded JS global property bracket invocation: window['\x61\x6c\x65\x72\x74'](...),
	// top['\u{0061}...'](...), self[/*foo*/'alert'/*bar*/](...), globalThis[/al/.source+/ert/.source](...)
	if bytes.IndexByte(b, '[') >= 0 && bytes.IndexByte(b, '(') >= 0 {
		if bytes.IndexByte(b, '\\') >= 0 || bytes.IndexByte(b, '+') >= 0 ||
			bytes.Contains(b, []byte("/*")) || containsMIMEFoldASCII(b, ".source") {
			var folded [2048]byte
			fn := foldJSObfuscation(b, folded[:])
			if fn > 0 && hasJSGlobalBracketSink(folded[:fn]) {
				return HTTPBehaviorActiveMarkup
			}
		} else if hasJSGlobalBracketSink(b) {
			return HTTPBehaviorActiveMarkup
		}
	}

	// Specific active HTML/SVG embed vectors not covered by basic <script>/<img onerror>
	if bytes.IndexByte(b, '<') >= 0 {
		if containsMIMEFoldASCII(b, "<object") && containsMIMEFoldASCII(b, "text/html") && containsMIMEFoldASCII(b, "<param") {
			return HTTPBehaviorActiveMarkup
		}
		if containsMIMEFoldASCII(b, "<embed") && (containsMIMEFoldASCII(b, "code=http") || containsMIMEFoldASCII(b, "src=http")) {
			return HTTPBehaviorActiveMarkup
		}
		if containsMIMEFoldASCII(b, "<svg") && containsMIMEFoldASCII(b, "<use") && containsMIMEFoldASCII(b, "data:image/svg+xml;base64,") {
			return HTTPBehaviorActiveMarkup
		}
		if containsMIMEFoldASCII(b, "<body") && containsMIMEFoldASCII(b, "background=") && containsMIMEFoldASCII(b, "<table") {
			return HTTPBehaviorActiveMarkup
		}
	}
	if (containsMIMEFoldASCII(b, `"/onerror="`) || containsMIMEFoldASCII(b, `'/onerror='`) || containsMIMEFoldASCII(b, `"/onload="`)) &&
		(containsMIMEFoldASCII(b, "&lpar;") || containsMIMEFoldASCII(b, "&#") || bytes.IndexByte(b, '(') >= 0) {
		return HTTPBehaviorActiveMarkup
	}
	return 0
}

// foldJSObfuscation performs a single bounded pass over b into dst, stripping /*...*/ comments,
// decoding \xHH, \u00HH, \u{0*HH}, and \DDD ASCII escapes, converting /lit/.source to 'lit',
// and collapsing adjacent quote concatenations ('a'+'b' -> 'ab').
func foldJSObfuscation(b, dst []byte) int {
	var stage1 [2048]byte
	n := 0
	limit := min(len(dst), len(stage1))
	for i := 0; i < len(b) && n < limit; i++ {
		// Strip /* ... */ block comments
		if b[i] == '/' && i+3 < len(b) && b[i+1] == '*' {
			end := bytes.Index(b[i+2:], []byte("*/"))
			if end >= 0 {
				i += 3 + end
				continue
			}
		}
		// Collapse /alpha/.source -> 'alpha'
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
		// Decode JS character escapes: \xHH, \u00HH, \u{0*HH}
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
	// Pass 2: collapse adjacent quote concatenations ('ale'+'rt' or 'a' + 'b')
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
		// Check receiver ending at b[:i]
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
				// Must either be invoked `[sink](` or chained with document/eval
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

func isCleanShellCommandSpan(b []byte) bool {
	for i := 0; i < len(b); i++ {
		c := b[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == ' ' || c == '.' || c == '-' || c == '_' || c == '/' || c == ':' {
			continue
		}
		return false
	}
	return true
}

func matchDirectParameterExploit(b []byte) HTTPBehavior {
	// Struts2 / OGNL parameter expressions (require explicit OGNL reflection/runtime token, never bare 2-byte bigrams)
	if (bytes.Contains(b, []byte("%{")) && (containsMIMEFoldASCII(b, "#context") || containsMIMEFoldASCII(b, "@ognl.") ||
		containsMIMEFoldASCII(b, "@java.lang.") || containsMIMEFoldASCII(b, "processbuilder") ||
		containsMIMEFoldASCII(b, "_memberaccess") || containsMIMEFoldASCII(b, "getruntime"))) ||
		(containsMIMEFoldASCII(b, "@java.lang.system@") || containsMIMEFoldASCII(b, "@java.lang.runtime@")) {
		return HTTPBehaviorTemplateProbe
	}

	// PHP CGI command-line flag injection (-d allow_url_include=on / auto_prepend_file)
	if containsMIMEFoldASCII(b, "allow_url_include") && (containsMIMEFoldASCII(b, "-d ") || containsMIMEFoldASCII(b, "-d+")) {
		return HTTPBehaviorCommand
	}

	// Backtick command substitution (`ping host.tld`, `whoami`, `curl ...`, `wget ...`)
	if bt1 := bytes.IndexByte(b, '`'); bt1 >= 0 && bt1+5 < len(b) {
		if bt2 := bytes.IndexByte(b[bt1+1:], '`'); bt2 >= 4 && bt2 <= 128 {
			inner := trimASCIISpaceBytes(b[bt1+1 : bt1+1+bt2])
			if isCleanShellCommandSpan(inner) &&
				(hasPrefixFoldASCII(inner, "ping ") || hasPrefixFoldASCII(inner, "curl ") ||
					hasPrefixFoldASCII(inner, "wget ") || hasPrefixFoldASCII(inner, "nslookup ") ||
					hasPrefixFoldASCII(inner, "cat /") || eqFoldASCII(inner, "whoami")) {
				return HTTPBehaviorCommand
			}
		}
	}

	// Explicit shell separator + OS diagnostic / downloader execution (e.g. `127.0.0.1 | whoami`, `rm -rf /tmp/*;wget http://...`)
	if bytes.IndexAny(b, "|;&") >= 0 {
		if (containsMIMEFoldASCII(b, "| whoami") || containsMIMEFoldASCII(b, "|whoami") ||
			containsMIMEFoldASCII(b, "; whoami") || containsMIMEFoldASCII(b, ";whoami") ||
			containsMIMEFoldASCII(b, "&& whoami") || containsMIMEFoldASCII(b, "|| whoami")) &&
			!containsMIMEFoldASCII(b, "echo ") {
			return HTTPBehaviorCommand
		}
		if (containsMIMEFoldASCII(b, ";wget http") || containsMIMEFoldASCII(b, ";curl http") ||
			containsMIMEFoldASCII(b, "|wget http") || containsMIMEFoldASCII(b, "|curl http") ||
			containsMIMEFoldASCII(b, "rm -rf /tmp/")) &&
			(containsMIMEFoldASCII(b, "chmod ") || containsMIMEFoldASCII(b, "http://") || containsMIMEFoldASCII(b, "https://")) {
			return HTTPBehaviorCommand
		}
	}

	// SQL boolean pipe subquery tautology (`1' || 1=(select 1) #`) and explicit system-catalog dump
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
	return 0
}

// peelHTTPParameterPayload URL-decodes rawSlice while preserving ASCII case (unlike sc.NormBytes
// which lowercases letters and would corrupt Base64), folds \u00HH / \xHH JSON escapes, and peels
// strictly formatted Base64 scalar tokens on the stack, firing ONLY when the decoded payload is
// 100% printable UTF-8 text matching a high-certainty multi-token exploit.
func peelHTTPParameterPayload(b []byte) HTTPBehavior {
	if len(b) < 12 || len(b) > 4096 {
		return 0
	}
	var urlBuf [2048]byte
	view := b
	if bytes.IndexByte(b, '%') >= 0 || bytes.IndexByte(b, '+') >= 0 {
		un := urlDecodeCasePreserving(b, urlBuf[:])
		if un >= 12 {
			view = urlBuf[:un]
		}
	}
	view = trimASCIISpaceBytes(view)
	if len(view) < 12 {
		return 0
	}

	var uBuf [1536]byte
	if bytes.IndexByte(view, '\\') >= 0 && (containsMIMEFoldASCII(view, `\u00`) || containsMIMEFoldASCII(view, `\x`)) {
		un := foldUnicodeHexEscapes(view, uBuf[:])
		if un >= 10 {
			uView := uBuf[:un]
			if beh := matchPeeledHighCertaintyExploit(uView); beh != 0 {
				return beh
			}
			view = uView
		}
	}

	// Try whole scalar value as a single strict Base64 token
	if beh := tryDecodeBase64ExploitToken(view); beh != 0 {
		return beh
	}

	// Try up to 4 quoted string literals inside JSON (`{"id":"<b64>"}`) or PHP serialized strings (`s:44:"<b64>"`)
	if bytes.IndexByte(view, '"') >= 0 {
		rem := view
		checked := 0
		for len(rem) >= 18 && checked < 4 {
			q1 := bytes.IndexByte(rem, '"')
			if q1 < 0 || q1+17 >= len(rem) {
				break
			}
			after := rem[q1+1:]
			q2 := bytes.IndexByte(after, '"')
			if q2 < 0 {
				break
			}
			tok := after[:q2]
			if len(tok) >= 16 && len(tok) <= 1536 {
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

func urlDecodeCasePreserving(src, dst []byte) int {
	// Only convert '+' to ' ' when '%' or JSON/PHP delimiters are also present (avoid mangling raw Base64 '+' signs!)
	plusAsSpace := bytes.IndexByte(src, '%') >= 0 && (bytes.Contains(src, []byte("%22")) || bytes.Contains(src, []byte("%3A")) ||
		bytes.Contains(src, []byte("%3a")) || bytes.Contains(src, []byte("%27")))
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

func tryDecodeBase64ExploitToken(tok []byte) HTTPBehavior {
	if len(tok) < 16 || len(tok) > 1536 {
		return 0
	}
	// Skip JWTs (3 dot-separated parts starting with eyJ) — handled by dedicated JWT tamper detector
	if hasPrefixFoldASCII(tok, "eyJ") && bytes.IndexByte(tok, '.') > 0 {
		return 0
	}
	// Validate strict padding placement (at most two trailing '=' signs)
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
	var decBuf [1152]byte
	dn, ok := decodeBase64NoAlloc(decBuf[:], tok)
	if !ok || dn < 10 {
		return 0
	}
	dec := decBuf[:dn]
	if !isPrintableUTF8Text(dec) {
		return 0
	}
	if beh := matchPeeledHighCertaintyExploit(dec); beh != 0 {
		return beh
	}
	if bytes.IndexByte(dec, '\\') >= 0 && (containsMIMEFoldASCII(dec, `\u00`) || containsMIMEFoldASCII(dec, `\x`)) {
		var foldBuf [1152]byte
		fn := foldUnicodeHexEscapes(dec, foldBuf[:])
		if fn >= 10 && isPrintableUTF8Text(foldBuf[:fn]) {
			if beh := matchPeeledHighCertaintyExploit(foldBuf[:fn]); beh != 0 {
				return beh
			}
			// Handle double-layered JSON("\u00HH" -> "<base64>") -> exploit
			if bytes.IndexByte(foldBuf[:fn], '"') >= 0 {
				rem := foldBuf[:fn]
				for checked := 0; len(rem) >= 18 && checked < 2; checked++ {
					q1 := bytes.IndexByte(rem, '"')
					if q1 < 0 || q1+17 >= len(rem) {
						break
					}
					after := rem[q1+1:]
					q2 := bytes.IndexByte(after, '"')
					if q2 < 0 {
						break
					}
					innerTok := after[:q2]
					if len(innerTok) >= 16 && len(innerTok) <= 1024 {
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

func tryDecodeSingleBase64Leaf(tok []byte) HTTPBehavior {
	if len(tok) < 16 || len(tok) > 1024 {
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
	if !ok || dn < 10 || !isPrintableUTF8Text(decBuf[:dn]) {
		return 0
	}
	return matchPeeledHighCertaintyExploit(decBuf[:dn])
}

func matchPeeledHighCertaintyExploit(p []byte) HTTPBehavior {
	// 1. SSTI / EL / OGNL / JNDI
	if idx := bytes.Index(p, []byte("{{")); idx >= 0 {
		if end := bytes.Index(p[idx+2:], []byte("}}")); end >= 3 && end <= 128 {
			expr := trimASCIISpaceBytes(p[idx+2 : idx+2+end])
			if isArithmeticTemplateProbe(expr) ||
				containsAnyFold(expr, "__class__", "__globals__", "__builtins__", "__mro__", "getruntime", "cycler", "lipsum", "self.", "config.") {
				return HTTPBehaviorTemplateProbe
			}
		}
	}
	if containsMIMEFoldASCII(p, "${jndi:") || containsMIMEFoldASCII(p, "@java.lang.system@") ||
		containsMIMEFoldASCII(p, "@java.lang.runtime@") ||
		(bytes.Contains(p, []byte("%{")) && containsAnyFold(p, "#context", "@ognl.", "processbuilder")) {
		return HTTPBehaviorTemplateProbe
	}

	// 2. Webshell / Server Script
	if containsMIMEFoldASCII(p, "<?php") &&
		containsAnyFold(p, "$_get", "$_post", "$_request", "$_cookie", "eval(", "system(", "passthru(", "shell_exec(", "assert(") {
		return HTTPBehaviorServerScript
	}

	// 3. Active Markup / XSS / XXE
	if containsMIMEFoldASCII(p, "<!entity") && (containsMIMEFoldASCII(p, "system ") || containsMIMEFoldASCII(p, "file://")) {
		return HTTPBehaviorExternalEntity
	}
	if bytes.IndexByte(p, '<') >= 0 {
		if containsMIMEFoldASCII(p, "<script") || containsMIMEFoldASCII(p, "<iframe") ||
			(containsMIMEFoldASCII(p, "<svg") && containsAnyFold(p, "onload", "onerror", "<script", "javascript:")) ||
			(containsMIMEFoldASCII(p, "<img") && containsAnyFold(p, "onerror", "onload", "javascript:")) ||
			(containsMIMEFoldASCII(p, "<meta") && containsMIMEFoldASCII(p, "http-equiv") && containsAnyFold(p, "url=", "&#")) ||
			(containsMIMEFoldASCII(p, "<body") && containsMIMEFoldASCII(p, "onload")) {
			return HTTPBehaviorActiveMarkup
		}
	}
	if containsMIMEFoldASCII(p, "javascript:alert(") || containsMIMEFoldASCII(p, "javascript:prompt(") ||
		containsMIMEFoldASCII(p, "javascript:eval(") ||
		((containsMIMEFoldASCII(p, `"/onerror=`) || containsMIMEFoldASCII(p, `'/onerror=`)) && containsAnyFold(p, "&lpar;", "&#", "alert", "prompt", "confirm")) {
		return HTTPBehaviorActiveMarkup
	}

	// 4. Path Traversal & Sensitive System Paths
	if bytes.Contains(p, []byte("../../")) || bytes.Contains(p, []byte(`..\..\`)) ||
		((bytes.Contains(p, []byte("../")) || bytes.Contains(p, []byte(`..\`))) &&
			containsAnyFold(p, "etc/passwd", "etc/shadow", "web-inf/web.xml", "win.ini", "boot.ini")) ||
		eqFoldASCII(trimASCIISpaceBytes(p), "/etc/passwd") || eqFoldASCII(trimASCIISpaceBytes(p), "/etc/shadow") ||
		containsMIMEFoldASCII(p, "/etc/passwd\x00") || containsMIMEFoldASCII(p, "/web-inf/web.xml") {
		return HTTPBehaviorSystemPath
	}

	// 5. OS Command Execution
	if bytes.IndexAny(p, "|;&`$") >= 0 {
		if containsAnyFold(p, "|| whoami", "&& whoami", "; whoami", "| whoami", ";whoami", "|whoami",
			"/bin/sh", "/bin/bash", "cmd.exe /c", "powershell ", "cat /etc/passwd", "xp_cmdshell") {
			return HTTPBehaviorCommand
		}
		if (bytes.Contains(p, []byte("$(")) || bytes.IndexByte(p, '`') >= 0) &&
			containsAnyFold(p, "whoami", "uname ", "curl ", "wget ", "nslookup ", "ping -c ") {
			return HTTPBehaviorCommand
		}
	}

	// 6. SQL Injection
	if containsAnyFold(p, "union select ", "union all select ", "union/*") &&
		(bytes.IndexAny(p, "',()") >= 0 || containsAnyFold(p, " from ", "null", "1,2")) {
		return HTTPBehaviorSQL
	}
	if (bytes.IndexAny(p, "'\"") >= 0 && containsAnyFold(p, " or 1=1", " and 1=2", " or '1'='1", " and '1'='2", "waitfor delay", "pg_sleep(", "benchmark(", "extractvalue(")) ||
		(bytes.Contains(p, []byte(") #")) && containsAnyFold(p, "\nor ", " or ")) {
		return HTTPBehaviorSQL
	}
	// Bare numeric boolean probe inside Base64 wrapper (e.g. `1 and 1=2`, `1 or 1=1`)
	tp := trimASCIISpaceBytes(p)
	if len(tp) >= 9 && len(tp) <= 32 && tp[0] >= '0' && tp[0] <= '9' &&
		(containsMIMEFoldASCII(tp, " and 1=2") || containsMIMEFoldASCII(tp, " and 1=1") || containsMIMEFoldASCII(tp, " or 1=1")) {
		return HTTPBehaviorSQL
	}

	return 0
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
