//go:build minirehs_regions

package secvec

import (
	"bytes"

	"github.com/yaklang/minirehs/ragel"
)

const (
	obfSfxExecFlag = iota
	obfSfxSubShell
	obfSfxDashE
	obfSfxDashExec
	obfSfxRuleEnd
)

const (
	obfPfxSlashSlash = iota
	obfPfxCommentOpen
	obfPfxUNCShare
)

var (
	obfCRLFPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{{ID: 0, Text: "\r\n"}},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	obfBlockCommentEndPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{{ID: 0, Text: "*/"}},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	obfShellSubstPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{{ID: 0, Text: "$("}},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	obfBraceOpenPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{{ID: 0, Text: "{{"}},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	obfBraceClosePlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{{ID: 0, Text: "}}"}},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	obfHashBracePlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{{ID: 0, Text: "#{"}},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	obfCompoundFilterPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{{ID: 0, Text: ")("}},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	obfDashDashPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{{ID: 0, Text: "--"}},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	obfSuffixPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{
				{ID: obfSfxExecFlag, Text: "--exec="},
				{ID: obfSfxSubShell, Text: "$("},
				{ID: obfSfxDashE, Text: " -e"},
				{ID: obfSfxDashExec, Text: " -exec"},
				{ID: obfSfxRuleEnd, Text: ";)"},
			},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	obfPrefixPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{
				{ID: obfPfxSlashSlash, Text: "//"},
				{ID: obfPfxCommentOpen, Text: "/*"},
				{ID: obfPfxUNCShare, Text: `\\`},
			},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	obfMailQuitPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{
				{ID: 0, Text: "\nquit\r"},
				{ID: 0, Text: "\nquit\n"},
				{ID: 0, Text: "\nQUIT\r"},
				{ID: 0, Text: "\nQUIT\n"},
			},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
)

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

// inspectHTTPObfuscatedParameter performs zero-allocation, bounded deobfuscation and peeling
// on HTTP request parameters when genre suppressors (source code, minified JS, technical docs)
// are inactive. It uses precomputed byte masks for O(1) fast-exit on ordinary parameters and
// outlines cold stack buffers so normal requests incur zero wasted stack zeroing.
func inspectHTTPObfuscatedParameter(rawSlice, normSlice []byte, hasNorm bool, rawMask, viewMask *[4]uint64, f *httpParamRef, meta *httpFieldMeta, v *PVec2x, immediate bool) HTTPBehavior {
	return (*fieldProjections)(nil).inspectHTTPObfuscatedParameter(rawSlice, normSlice, hasNorm, rawMask, viewMask, f, meta, v, immediate)
}

func (views *fieldProjections) inspectHTTPObfuscatedParameter(rawSlice, normSlice []byte, hasNorm bool, rawMask, viewMask *[4]uint64, f *httpParamRef, meta *httpFieldMeta, v *PVec2x, immediate bool) HTTPBehavior {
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
	var track uint8
	if hasNorm && len(normSlice) > 0 {
		track = 1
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
			if beh := inspectParameterFacts(view, views.parameterFacts(view, track), viewMarkup|viewMasked); beh != 0 {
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

		return inspectParameterFacts(view, views.parameterFacts(view, track), viewDirect|viewPeeled|viewMasked)
	}
	// Disjoint checks share the same facts only on this spelling.
	if immediate && (f.loc == LocQuery || f.loc == LocBody || f.loc == LocCookie) {
		var checks viewChecks
		if viewMask[0]&jsMarkupMask0 != 0 || viewMask[1]&jsMarkupMask1 != 0 {
			checks |= viewMarkup
		}
		if f.loc != LocCookie && (viewMask[0]&directMask0 != 0 || viewMask[1]&directMask1 != 0) {
			checks |= viewDirect
		}
		if checks != 0 {
			if beh := inspectParameterFacts(view, views.parameterFacts(view, track), checks|viewMasked); beh != 0 {
				return beh
			}
		}
	}
	if f.loc == LocQuery || f.loc == LocBody {
		if meta.component == httpValueOnly && len(rawSlice) >= 12 {
			// An outer form encoding can leave one URL layer on the
			// normalized view. Never infer another plus-to-space rewrite.
			if hasNorm && !meta.conflict && !meta.broken && !meta.overflow && !meta.filename &&
				len(view) <= maxNumericView && jsonDigit(view[0]) && maskHas(viewMask, '%') && peeledNumericSQL(view) {
				return HTTPBehaviorSQL
			}
			hasSlash := maskHas(rawMask, '\\')
			if hasSlash && meta.container == httpJSON && !meta.conflict && !meta.broken && !meta.overflow && !meta.truncated &&
				!meta.filename && meta.invalidEscapes == 0 && (jsonDigit(rawSlice[0]) || rawSlice[0] == '\\') && views.jsonNumericSQL(rawSlice) {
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
				return views.peelHTTPParameterPayloadCold(rawSlice, hasSlash, hasPct, hasQuote, view, track)
			}
		}
	}
	return 0
}

// Interpret JSON string escapes before any embedded byte escapes.
// Neither view can grow. Consume the whole scalar or keep the original
// decision, and never expose this speculative view to a benign verifier.
func jsonNumericSQL(raw []byte) bool {
	return (*fieldProjections)(nil).jsonNumericSQL(raw)
}

func (views *fieldProjections) jsonNumericSQL(raw []byte) bool {
	if len(raw) > maxNumericView {
		return false
	}
	var buf [maxNumericView]byte
	field, ok := views.json(raw, buf[:0], true)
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

const (
	clientScannerVT = iota
	clientScannerEngine
	clientScannerPlugin
	clientFuzzer
	clientScannerSQL
	clientScannerWeb
)

var scannerUserAgents = compileTermGroups([][]string{
	clientScannerVT:     {"openvas-vt", "openvasvt", "openvas/", "; openvas)"},
	clientScannerEngine: {"nuclei - ", "nuclei/"},
	clientScannerPlugin: {"_sql_injection.nasl", ".nasl'"},
	clientFuzzer:        {"fuzz faster u fool"},
	clientScannerSQL:    {"sqlmap/"},
	clientScannerWeb:    {"nikto/"},
})

func isOffensiveScannerUA(ua []byte, m *[4]uint64, v *PVec2x) bool {
	if v[DimReconScannerSignal] >= 0.70 {
		return true
	}
	agents := scannerUserAgents.read(ua)
	if maskLetter(m, 'v') && maskLetter(m, 'p') && maskLetter(m, 'n') && maskLetter(m, 's') &&
		agents.has(clientScannerVT) {
		return true
	}
	return maskLetter(m, 'z') && maskLetter(m, 'f') && agents.has(clientFuzzer) ||
		maskLetter(m, 'n') && maskLetter(m, 'u') && maskLetter(m, 'c') && maskLetter(m, 'l') && agents.has(clientScannerEngine) ||
		maskLetter(m, 'q') && maskLetter(m, 's') && maskHas(m, '/') && agents.has(clientScannerSQL) ||
		maskLetter(m, 'k') && maskLetter(m, 'n') && maskHas(m, '/') && agents.has(clientScannerWeb) ||
		maskHas(m, '.') && (maskHas(m, '_') || maskHas(m, '\'')) && agents.has(clientScannerPlugin)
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
	if cues.char('%') || cues.char('+') {
		var dec [2048]byte
		if n := urlDecodeCasePreservingForcePlus(tail, dec[:]); n > 0 && !bytes.Equal(tail, dec[:n]) {
			d := dec[:n]
			next := peekPeelCues(d)
			if beh := inspectPeelAndMarkup(d, next); beh != 0 {
				return beh
			}
			if beh := matchDirectCore(d, next, directAfterPeel); beh != 0 {
				return beh
			}
		}
	}
	return matchDirectCore(tail, cues, directAfterPeel)
}

// A single index lookup pass serves all recognizers for this view. A
// transformed view always gets its own index, even at the same length.
// The peeled core also checks embedded tags and event sinks. Keep the
// original precedence (raw and folded peeled checks, then raw and folded
// markup checks) while sharing each entity fold and its index.
func inspectPeelAndMarkup(b []byte, f peelFacts) HTTPBehavior {
	if beh := matchPeeledCore(b, f); beh != 0 {
		return beh
	}
	if f.mayFoldHTMLEntity() {
		// The initial entity verifier sees a shorter prefix than the
		// markup verifier. Beyond it, preserve both boundaries and
		// let raw markup win before considering later decoded evidence.
		if len(b) > peeledEntityLimit {
			if beh := matchPeeledEntityFolded(b); beh != 0 {
				return beh
			}
			return matchMarkupWithCues(b, f)
		}
		return inspectPeeledEntityPair(b, f)
	}
	return matchMarkupCore(b, f.without(cueEmbed|cueAction))
}

//go:noinline
func inspectPeeledEntityPair(b []byte, f peelFacts) HTTPBehavior {
	var folded [2048]byte
	n, changed := foldHTMLNullAndEntities(b, folded[:])
	if !changed || n == 0 {
		return matchMarkupCore(b, f.without(cueEmbed|cueAction))
	}
	d := folded[:n]
	next := peekPeelCues(d)
	if beh := matchPeeledCore(d, next); beh != 0 {
		return beh
	}
	if beh := matchMarkupCore(b, f.without(cueEmbed|cueAction)); beh != 0 {
		return beh
	}
	return matchMarkupCore(d, next.without(cueEmbed|cueAction))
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
	idx, _ := obfCRLFPlan.FindFirst(b)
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
func (f *peelFacts) mayFoldHTMLEntity() bool {
	return f.has(peelNamedEntity) || f.char(0) || f.has(peelNumericEntity)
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

func matchMarkupWithCues(b []byte, f peelFacts) HTTPBehavior {
	return inspectMarkup(b, f, false)
}
func inspectMarkup(b []byte, f peelFacts, masked bool) HTTPBehavior {
	if beh := matchMarkup(b, f, masked); beh != 0 {
		return beh
	}
	if f.mayFoldHTMLEntity() {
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
func matchFoldedJSGlobalBracket(b []byte, f peelFacts) bool {
	if !f.char('\\') && !f.char('+') && !f.has(peelComment) && !f.has(peelSource) {
		return hasJSGlobalBracketSink(b)
	}
	// Even an identity fold is bounded by the staging buffer.
	if !f.has(peelJsEscape) && !f.has(peelComment) && !(f.char('/') && f.has(peelSource)) && !(f.char('+') && (f.char('\'') || f.char('"'))) {
		return hasJSGlobalBracketSink(b[:min(len(b), 2048)])
	}
	var folded [2048]byte
	fn := foldJSObfuscation(b, folded[:])
	return fn > 0 && hasJSGlobalBracketSink(folded[:fn])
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
			a := fastSeekLowerNeedle(tag, "src")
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
				(hasPrefixFoldASCII(src, "http:") || hasPrefixFoldASCII(src, "https:") || obfPrefixPlan.MatchPrefix(src)&(1<<obfPfxSlashSlash) != 0) {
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

func matchMarkup(b []byte, f peelFacts, masked bool) HTTPBehavior {
	if f.char('[') && f.char('(') &&
		(masked || f.cues()&cueReceiver != 0 || f.char('\\') || f.has(peelComment) || f.char('+') || f.has(peelSource)) {
		if (!masked || f.char('{')) && (f.has(peelBracketSum) || f.has(peelBracketNot)) &&
			(f.has(peelBracketTruthy) || f.has(peelBracketCast) || f.has(peelBracketBool)) {
			return HTTPBehaviorActiveMarkup
		}
		if matchFoldedJSGlobalBracket(b, f) {
			return HTTPBehaviorActiveMarkup
		}
	}
	if (masked || f.cues()&cueAction != 0) && f.char('=') && maskLetter(&f.Mask, 'o') && maskLetter(&f.Mask, 'n') && hasHTMLEventSink(b) {
		return HTTPBehaviorActiveMarkup
	}
	if (masked || f.cues()&cueEmbed != 0) && f.char('<') && matchActiveEmbedTags(b) {
		return HTTPBehaviorActiveMarkup
	}
	if (f.has(peelOnErrorDouble) || f.has(peelOnErrorSingle) || f.has(peelOnLoadDouble)) &&
		(f.has(peelParenEntity) || f.has(peelNumericEntity) || f.char('(')) {
		return HTTPBehaviorActiveMarkup
	}
	return 0
}
func matchMarkupCore(b []byte, f peelFacts) HTTPBehavior {
	return matchMarkup(b, f, false)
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
			end, _ := obfBlockCommentEndPlan.FindFirst(b[i+2:])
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

var jsHostObjectsTerms = compileTerms("document", "cookie", "domain", "eval")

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
				if (len(after) > 0 && after[0] == '(') || jsHostObjectsTerms.ContainsAny(b) {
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

type directScope uint8

const (
	directStandalone directScope = iota
	directMasked
	directAfterPeel
)

// The caller chooses the evidence policy. A tail that reaches this stage
// has already passed the shared checks on this exact view.
func matchDirectCore(b []byte, f peelFacts, scope directScope) HTTPBehavior {
	masked := scope == directMasked
	checked := scope == directAfterPeel

	// Struts2 / OGNL parameter expressions
	if f.cues()&(cueVM|cueDirect) != 0 {
		if (f.has(peelExpression) && (f.has(peelContext) || f.has(peelOgnl) ||
			f.has(peelJavaLang) || f.has(peelProcessBuilder) ||
			f.has(peelMemberAccess) || f.has(peelGetRuntime))) ||
			(f.has(peelJavaSystem) || f.has(peelJavaRuntime)) {
			return HTTPBehaviorTemplateProbe
		}
		// PHP CGI command-line flag injection
		if f.has(peelAllowInclude) && (f.has(peelFlagSpace) || f.has(peelFlagPlus)) {
			return HTTPBehaviorCommand
		}
		// VBScript obfuscated Eval/Execute concatenation
		if (!masked || f.char('(') && (f.char('&') || f.char('.'))) && (f.has(peelScriptTimeout) ||
			((f.has(peelSplitEval) || f.has(peelEval) || f.has(peelEvalSpace)) &&
				f.has(peelConcat) && f.has(peelScriptTarget))) {
			return HTTPBehaviorCommand
		}
	}

	if !checked && f.char(0x60) && matchBacktickCmd(b) {
		return HTTPBehaviorCommand
	}
	if f.cues()&cueShell != 0 && f.shellSeparator(masked) && matchShellOperands(b, f, checked) {
		return HTTPBehaviorCommand
	}
	if f.cues()&(cueSQL|cueUnion|cueDirect) != 0 {
		if f.has(peelCommentBang) && f.has(peelUnion) && f.has(peelSelect) {
			return HTTPBehaviorSQL
		}
		if !checked && f.databaseExpression() {
			return HTTPBehaviorSQL
		}
		if f.char('\'') && f.has(peelPipes) &&
			f.has(peelSubSelect) && (f.char('#') || f.has(peelDashes)) {
			return HTTPBehaviorSQL
		}
		if f.has(peelSelectFrom) && (!masked || b[0] == ' ' || (b[0]|0x20) == 's') {
			start := trimASCIISpaceBytes(b)
			if hasPrefixFoldASCII(start, "select * from ") {
				tail := start[len("select * from "):]
				if hasPrefixFoldASCII(tail, "all_tables") || hasPrefixFoldASCII(tail, "dba_users") ||
					hasPrefixFoldASCII(tail, "v$version") || hasPrefixFoldASCII(tail, "information_schema.") ||
					hasPrefixFoldASCII(tail, "pg_catalog.") || hasPrefixFoldASCII(tail, "sqlite_master") {
					return HTTPBehaviorSQL
				}
			}
		}
	}
	if checked {
		return 0
	}
	return matchKnownDatabaseSyntax(b, f, masked)
}
func (f *peelFacts) dateLoop() bool {
	return f.has(peelDate) && f.has(peelWhile) && f.has(peelDateDelta)
}
func (f *peelFacts) databaseExpression() bool {
	return ((f.has(peelJsonExtract) || f.has(peelJsonDepth)) && f.has(peelLogical) && f.char('=')) ||
		(f.has(peelDeclare) && f.has(peelDeclarationSource))
}

func (f *peelFacts) shellSeparator(masked bool) bool {
	return f.char('|') || f.char(';') || f.char('&') && (!masked || f.char(' ') || f.char('$') || f.char('+') ||
		maskLetter(&f.Mask, 'w') && maskLetter(&f.Mask, 'h') && maskLetter(&f.Mask, 'i'))
}

// Keep the command verb inside the matching substitution.
func shellSubstitution(b []byte) bool {
	for len(b) > 2 {
		i, _ := obfShellSubstPlan.FindFirst(b)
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
	if obfSuffixPlan.MatchSuffix(prefix)&(1<<obfSfxExecFlag) != 0 {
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

// The caller has verified a separator and a shell cue on this view.
func matchShellOperands(b []byte, f peelFacts, checked bool) bool {
	if !checked && f.has(peelWhoami) && separatedCommand(b, "whoami") && !f.has(peelEcho) {
		return true
	}
	if f.has(peelListAnd) || f.has(peelListSemi) || f.has(peelListPipe) {
		return true
	}
	if (f.has(peelWgetSemi) || f.has(peelCurlSemi) ||
		f.has(peelWgetPipe) || f.has(peelCurlPipe) ||
		f.has(peelRemoveTemp)) &&
		(f.has(peelChmod) || f.has(peelHttp) || f.has(peelHttps)) {
		return true
	}
	if f.has(peelIfs) &&
		f.has(peelIfsOperand) {
		return true
	}
	if f.has(peelLookupHosts) ||
		(f.has(peelArithmetic) && f.char('*')) {
		return true
	}
	if f.has(peelCat) && (f.char('\'') || f.char('"')) {
		return hasQuoteSplitCatEtc(b)
	}
	return false
}

var quotedPathTargetsTerms = compileTerms("/etc/passwd", "/etc/shadow")

//go:noinline
func hasQuoteSplitCatEtc(b []byte) bool {
	var stripped [512]byte
	sn := stripQuotesAndBackslashes(b, stripped[:])
	return sn >= 10 && quotedPathTargetsTerms.ContainsAny(stripped[:sn])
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

var predicateClosuresTerms = compileTerms("function", "sleep(", "eval(", "return ", "while(")

// A $where expression must occupy a property slot with its own value.
// A directive in a comment, rule literal or variable type is not a slot.
func hasWherePredicate(b []byte) bool {
	for off := 0; off < len(b); {
		i := fastSeekLowerNeedle(b[off:], "$where")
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
				!predicateClosuresTerms.ContainsAny(expr) {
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
		i := fastSeekLowerNeedle(b[off:], "db.")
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
		if !obfCompoundFilterPlan.HasAny(attr[j+1:]) {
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

func matchKnownDatabaseSyntax(b []byte, f peelFacts, masked bool) HTTPBehavior {
	if f.cues()&cueDatabase != 0 || masked {
		if f.char('$') && f.char(':') {
			if f.has(peelWhere) && hasWherePredicate(b) {
				return HTTPBehaviorSQL
			}
			if (f.char('[') || f.char('{')) && (f.char('\'') || f.char(',') || f.char('"')) && hasObjectOperator(b) {
				return HTTPBehaviorSQL
			}
		}
		if f.has(peelDb) && f.char('(') && hasDatabaseCall(b) {
			return HTTPBehaviorSQL
		}
		if (!masked || f.char(';')) && f.dateLoop() {
			return HTTPBehaviorSQL
		}
		if f.has(peelOid) && f.has(peelAssignment) {
			return HTTPBehaviorSQL
		}
	}
	if f.has(peelFilter) && f.char('=') && f.char(')') && hasCompoundFilter(b) {
		return HTTPBehaviorSQL
	}
	return 0
}

type viewChecks uint8

const (
	viewMarkup viewChecks = 1 << iota
	viewDirect
	viewPeeled
	viewMasked
)

// A new spelling owns one cursor. A decoded child cannot inherit the
// parent's checks, even when lengths or byte masks happen to coincide.
func inspectParameterView(b []byte, checks viewChecks) HTTPBehavior {
	if checks&(viewMarkup|viewDirect|viewPeeled) == 0 {
		return 0
	}
	f := peekPeelCues(b)
	return inspectParameterFacts(b, f, checks)
}
func inspectParameterFacts(b []byte, f peelFacts, checks viewChecks) HTTPBehavior {
	masked := checks&viewMasked != 0
	if checks&viewMarkup != 0 {
		if h := inspectMarkup(b, f, masked); h != 0 {
			return h
		}
		f.completed |= viewMarkup
	}
	if checks&viewDirect != 0 {
		scope := directStandalone
		if masked {
			scope = directMasked
		}
		if h := matchDirectCore(b, f, scope); h != 0 {
			return h
		}
		f.completed |= viewDirect
		if masked {
			f.completed |= viewMasked
		}
	}
	if checks&viewPeeled != 0 {
		return matchPeeledWithCues(b, f)
	}
	return 0
}

// peelHTTPParameterPayloadCold peels \u00HH / \xHH JSON escapes, URL-decodes while preserving
// ASCII case, and peels strictly formatted Base64 scalar tokens on the stack.
//
//go:noinline
func (views *fieldProjections) peelHTTPParameterPayloadCold(b []byte, hasSlash, hasPct, hasQuote bool, checked []byte, track uint8) HTTPBehavior {
	if len(b) < 12 || len(b) > 6144 {
		return 0
	}
	view := b

	// Step 1: Fold JSON \u00HH / \xHH escapes FIRST (so `\u0025` becomes `%` before URL-decoding).
	if hasSlash && views.hasScalarEscape(view) {
		var uBuf [2048]byte
		un := foldUnicodeHexEscapes(view, uBuf[:])
		if un >= 8 {
			uView := uBuf[:un]
			facts := peekPeelCues(uView)
			if beh := inspectParameterFacts(uView, facts, viewMarkup|viewDirect|viewPeeled); beh != 0 {
				return beh
			}
			view = uView
			hasPct = hasPct || facts.char('%')
			hasQuote = hasQuote || facts.char('"')
		}
	}

	// Step 2: Case-preserving URL decode (never lowercases, so Base64 stays intact).
	var decMask [4]uint64
	hasDecMask := false
	if hasPct {
		var urlBuf [2048]byte
		var urlView []byte
		var facts peelFacts
		var prefix bool
		if views != nil && len(view) <= len(views.output[0]) && len(view) == len(b) && &view[0] == &b[0] {
			form := findByte(view, '+') >= 0 && quotedFormCues.matches(view) != 0
			urlView, decMask, prefix = views.containerPrefix(view, form, len(urlBuf), &facts)
		} else {
			n := urlDecodeCasePreservingMasked(view, urlBuf[:], &decMask)
			urlView = urlBuf[:n]
		}
		hasDecMask = true
		if len(urlView) >= 8 {
			if !bytes.Equal(urlView, view) {
				// The scanner's normalized track can contain the exact same
				// bytes. Only reuse recognition on byte equality: folding case
				// or interpreting '+' differently can change the result.
				var checks viewChecks
				same := bytes.Equal(urlView, checked)
				if !same {
					if decMask[0]&jsMarkupMask0 != 0 || decMask[1]&jsMarkupMask1 != 0 {
						checks |= viewMarkup
					}
					if decMask[0]&directMask0 != 0 || decMask[1]&directMask1 != 0 {
						checks |= viewDirect
					}
				}
				if decMask[0]&peeledTriggerMask0 != 0 || decMask[1]&peeledTriggerMask1 != 0 {
					checks |= viewPeeled
				}
				if checks != 0 || maskHas(&decMask, '\\') {
					if !prefix {
						if same {
							facts = views.parameterFacts(urlView, track)
						} else {
							facts = peekPeelCues(urlView)
						}
					}
					if beh := inspectParameterFacts(urlView, facts, checks|viewMasked); beh != 0 {
						return beh
					}
					if facts.has(peelScalarEscape) {
						var uBuf2 [2048]byte
						un2 := foldUnicodeHexEscapes(urlView, uBuf2[:])
						if un2 >= 8 {
							u2 := uBuf2[:un2]
							if beh := inspectParameterView(u2, viewMarkup|viewDirect|viewPeeled); beh != 0 {
								return beh
							}
							urlView = u2
							hasDecMask = false
						}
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

var quotedFormCues = newMiniMaskAC([]miniMaskACPat{{0, "%22"}, {0, "%3a"}, {0, "%27"}})

// The automatic view follows the enclosing grammar. A literal plus in
// a path stays literal unless an escaped quotation or colon is present.
func urlDecodeCasePreservingMasked(src, dst []byte, mask *[4]uint64) int {
	plan := containerPlan
	if findByte(src, '+') >= 0 && quotedFormCues.matches(src) != 0 {
		plan = formContainerPlan
	}
	b, _ := plan.Decode(dst[:0:len(dst)], src, mask)
	return len(b)
}

func urlDecodeCasePreserving(src, dst []byte) int {
	return urlDecodeCasePreservingMasked(src, dst, nil)
}

func urlDecodeCasePreservingForcePlus(src, dst []byte) int {
	return urlDecodeCasePreservingImpl(src, dst, true)
}

func urlDecodeCasePreservingImpl(src, dst []byte, plusAsSpace bool) int {
	plan := containerPlan
	if plusAsSpace {
		plan = formContainerPlan
	}
	b, _ := plan.Decode(dst[:0:len(dst)], src, nil)
	return len(b)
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
	var decBuf [1536]byte
	dn := decodeHTTPBase64(decBuf[:], tok)
	if dn == 0 {
		return 0
	}
	dec := decBuf[:dn]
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
	var decBuf [768]byte
	dn := decodeHTTPBase64(decBuf[:], tok)
	if dn == 0 {
		return 0
	}
	return matchPeeledHighCertaintyExploit(decBuf[:dn])
}

func matchPeeledHighCertaintyExploit(p []byte) HTTPBehavior {
	return matchPeeledWithCues(p, peekPeelCues(p))
}

func matchPeeledWithCues(p []byte, f peelFacts) HTTPBehavior {
	if beh := matchPeeledCore(p, f); beh != 0 {
		return beh
	}
	if (f.completed&viewMarkup == 0 || len(p) > peeledEntityLimit) && f.mayFoldHTMLEntity() {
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

var nestedSetOperatorsTerms = compileTerms(" union all select ", " union select ")

// A read-only SELECT over an intact derived table can carry a UNION
// inside that table. This only qualifies the extra peeled-view witness.
// The normal SQL model and the independent grammar still inspect it.
func nestedUnionProjection(b []byte) bool {
	b = trimASCIISpaceBytes(b)
	if !hasPrefixFoldASCII(b, "select ") || bytes.IndexAny(b, ";'\"/\\#=<>!") >= 0 || obfDashDashPlan.HasAny(b) {
		return false
	}
	i := fastSeekLowerNeedle(b, " from (select ")
	if i < 0 {
		return false
	}
	_, rest, ok := bytes.Cut(b[i+7:], []byte(")"))
	if !ok || bytes.IndexByte(b[:i+7], '(') != i+6 || containsMIMEFoldASCII(rest, "union") {
		return false
	}
	projection := b[i+7 : len(b)-len(rest)-1]
	return !bytes.ContainsAny(projection, "()") && nestedSetOperatorsTerms.ContainsAny(projection) && !hasForbiddenSQLErrSysToken(b)
}

// Only a lookup with an operand can be evaluated. In particular, rule
// definitions often contain just the lookup prefix as a search string.
func hasLookupTarget(b []byte) bool {
	const prefix = "${jndi:"
	for len(b) > len(prefix) {
		i := fastSeekLowerNeedle(b, prefix)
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

const (
	scriptPhpCall = iota
	scriptPhpInput
	scriptPhpInclude
)

var phpScriptTerms = compileTermGroups([][]string{
	scriptPhpCall: {
		"eval(", "system(", "passthru(", "shell_exec(", "assert(", "exec(", "popen(", "proc_open(",
		"file_put_contents(", "call_user_func(",
	},
	scriptPhpInput: {"$_get", "$_post", "$_request", "$_cookie"},
	scriptPhpInclude: {
		"include $", "include($", "include_once $", "include_once($", "require $", "require($",
		"require_once $", "require_once($", "](", "] (", "echo $_", "print $_", "eval ", "system ",
		"assert ",
	},
})

func hasPHPAction(b []byte) bool {
	for len(b) > 5 {
		i := fastSeekLowerNeedle(b, "<?php")
		if i < 0 {
			return false
		}
		code, rest, _ := bytes.Cut(b[i+5:], []byte("?>"))
		b = rest
		actions := phpScriptTerms.read(code)
		if actions.has(scriptPhpCall) {
			return true
		}
		if actions.has(scriptPhpInput) &&
			actions.has(scriptPhpInclude) {
			return true
		}
	}
	return false
}

var interpreterCallsTerms = compileTerms("exec(", "system(", "popen(", "processbuilder(")

// A semicolon elsewhere in a manifest or JS declaration does not run a
// shell. Bind the executable to a command boundary or an invocation.
func hasInterpreterInvocation(b []byte) bool {
	for _, name := range [...]string{"/bin/sh", "/bin/bash", "powershell"} {
		for off := 0; off < len(b); {
			i := fastSeekLowerNeedle(b[off:], name)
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
			if n == 0 || shellCommandPosition(left) || left[n-1] == '`' || obfSuffixPlan.MatchSuffix(left)&(1<<obfSfxSubShell) != 0 {
				return true
			}
			if n > 96 {
				left = left[n-96:]
			}
			if obfSuffixPlan.MatchSuffix(left)&((1<<obfSfxDashE)|(1<<obfSfxDashExec)) != 0 ||
				interpreterCallsTerms.ContainsAny(left) {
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
	alert := hasPrefixFoldASCII(t, "alert ") && obfSuffixPlan.MatchSuffix(t)&(1<<obfSfxRuleEnd) != 0 && containsMIMEFoldASCII(t, " -> ") && containsMIMEFoldASCII(t, "content:")
	for len(t) >= 7 {
		i := fastSeekLowerNeedle(t, "union")
		if i < 0 {
			return false
		}
		after := t[i+5:]
		if hasPrefixFoldASCII(after, " select ") || hasPrefixFoldASCII(after, " all select ") || obfPrefixPlan.MatchPrefix(after)&(1<<obfPfxCommentOpen) != 0 {
			if !rule && !alert {
				return true
			}
			left := t[:i]
			quote := bytes.LastIndexByte(left, '"')
			end := bytes.IndexByte(after, '"')
			if quote < 1 || ragel.CountByte(left, '"')%2 == 0 || end < 0 {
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
			i := fastSeekLowerNeedle(b[off:], test)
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

var (
	peeledTemplateObjectsTerms = compileTerms(
		"__class__", "__globals__", "__builtins__", "__mro__", "getruntime", "cycler", "lipsum",
		"self.", "config.",
	)
	peeledJavaMethodsTerms = compileTerms("t(java.lang.", "getruntime", "processbuilder")
)

func matchPeeledCore(p []byte, f peelFacts) HTTPBehavior {
	// Expression interpolation and template directives.
	if f.has(peelBraces) || f.has(peelInterpolation) {
		if idx, _ := obfBraceOpenPlan.FindFirst(p); idx >= 0 {
			if end, _ := obfBraceClosePlan.FindFirst(p[idx+2:]); end >= 3 && end <= 128 {
				expr := trimASCIISpaceBytes(p[idx+2 : idx+2+end])
				if isArithmeticTemplateProbe(expr) ||
					peeledTemplateObjectsTerms.ContainsAny(expr) {
					return HTTPBehaviorTemplateProbe
				}
			}
		}
		if idx, _ := obfHashBracePlan.FindFirst(p); idx >= 0 {
			if end := bytes.IndexByte(p[idx+2:], '}'); end >= 3 && end <= 128 {
				expr := trimASCIISpaceBytes(p[idx+2 : idx+2+end])
				if isArithmeticTemplateProbe(expr) || peeledJavaMethodsTerms.ContainsAny(expr) {
					return HTTPBehaviorTemplateProbe
				}
			}
		}
	}
	if f.cues()&cueTag != 0 && f.has(peelAssign) &&
		f.has(peelConstructor) {
		return HTTPBehaviorTemplateProbe
	}
	if f.cues()&cueVM != 0 {
		if hasLookupTarget(p) || f.has(peelJavaSystem) ||
			f.has(peelJavaRuntime) ||
			(f.has(peelExpression) && f.has(peelRuntimeObject)) {
			return HTTPBehaviorTemplateProbe
		}
	}
	if f.cues()&cueTag != 0 {
		if f.has(peelExecDirective) && f.has(peelExecAttribute) {
			return HTTPBehaviorCommand
		}
		if f.has(peelIncludeDirective) && f.has(peelIncludeAttribute) {
			return HTTPBehaviorSystemPath
		}
		if hasPHPAction(p) {
			return HTTPBehaviorServerScript
		}
		if f.has(peelEntity) && (f.has(peelExternalSystem) || f.has(peelLocalFile)) {
			return HTTPBehaviorExternalEntity
		}
	}
	if f.completed&viewMarkup == 0 && f.cues()&cueEmbed != 0 && matchActiveEmbedTags(p) {
		return HTTPBehaviorActiveMarkup
	}

	if f.completed&viewMarkup == 0 && f.char('=') && f.cues()&cueAction != 0 && hasHTMLEventSink(p) {
		return HTTPBehaviorActiveMarkup
	}
	if f.cues()&cueScript != 0 && f.cues()&cueAction != 0 && (f.has(peelJsScheme) || f.has(peelVbScheme)) && scriptAction(p) {
		return HTTPBehaviorActiveMarkup
	}
	if f.cues()&cueAction != 0 && len(p) > 1 && (p[0] == '"' || p[0] == '\'') && (f.has(peelQuotedEndDouble) || f.has(peelQuotedEndSingle)) && scriptAction(p[1:]) {
		return HTTPBehaviorActiveMarkup
	}
	if f.cues()&cueScript != 0 && (f.has(peelOnErrorDoubleStart) || f.has(peelOnErrorSingleStart)) &&
		f.has(peelEventOperand) {
		return HTTPBehaviorActiveMarkup
	}

	// Path Traversal, Sensitive System Paths, and Windows UNC Admin Shares
	if f.cues()&cuePath != 0 {
		if f.has(peelParents) || f.has(peelParentsWin) ||
			((f.has(peelParent) || f.has(peelParentWin)) &&
				f.has(peelSystemPath)) ||
			eqFoldASCII(trimASCIISpaceBytes(p), "/etc/passwd") || eqFoldASCII(trimASCIISpaceBytes(p), "/etc/shadow") ||
			f.has(peelTerminatedPath) || f.has(peelWebDescriptor) {
			return HTTPBehaviorSystemPath
		}
		if obfPrefixPlan.MatchPrefix(trimASCIISpaceBytes(p))&(1<<obfPfxUNCShare) != 0 && f.has(peelShare) &&
			f.has(peelWindowsPath) {
			return HTTPBehaviorSystemPath
		}
	}
	// OS Command Execution
	if f.cues()&cueShell != 0 && (f.char('|') || f.char(';') || f.char('&') || f.char('`') || f.char('$')) {
		if f.has(peelWhoami) && separatedCommand(p, "whoami") || hasInterpreterInvocation(p) || f.has(peelShellOperand) {
			return HTTPBehaviorCommand
		}
		if f.has(peelIfs) &&
			f.has(peelIfsOperand) {
			return HTTPBehaviorCommand
		}
		if f.has(peelArithmetic) && f.char('*') {
			return HTTPBehaviorCommand
		}
	}
	if f.completed&viewDirect == 0 && f.char(0x60) && matchBacktickCmd(p) || f.has(peelSubstitute) && shellSubstitution(p) {
		return HTTPBehaviorCommand
	}

	// SQL injection
	if f.has(peelUnion) && hasUnionProjection(p) &&
		((f.char('\'') || f.char(',') || f.char('(') || f.char(')')) || f.has(peelUnionProjection)) && !nestedUnionProjection(p) {
		return HTTPBehaviorSQL
	}
	if f.cues()&cueSQL != 0 {
		if f.has(peelSelectSleep) || f.completed&viewDirect == 0 && f.databaseExpression() {
			return HTTPBehaviorSQL
		}
	}
	// A complete numeric scalar can contain tabs or block comments
	// instead of the literal spaces used by the cue dictionary.
	if len(p) >= 8 && (jsonDigit(p[0]) || f.cues()&cuePredicate != 0) && decodedNumericSQL(trimASCIISpaceBytes(p), true) {
		return HTTPBehaviorSQL
	}
	if f.cues()&cuePredicate != 0 {
		if ((f.char('\'') || f.char('"')) && (hasQuotedSQLComparison(p) || f.has(peelPredicate))) ||
			(f.has(peelCloseHash) && f.has(peelOr)) {
			return HTTPBehaviorSQL
		}
	}
	// NoSQL / LDAP Injection
	if f.completed&viewDirect == 0 {
		if beh := matchKnownDatabaseSyntax(p, f, false); beh != 0 {
			return beh
		}
	} else if f.completed&viewMasked != 0 && !f.char(';') && f.dateLoop() {
		// An immediate-only check requires the statement terminator.
		return HTTPBehaviorSQL
	}

	// Mail / Protocol CRLF Injection (SMTP / IMAP line-start commands)
	if f.cues()&cueMail != 0 && f.char('\n') && hasMailCRLFCommand(p) {
		return HTTPBehaviorSmuggling
	}

	return 0
}

var mailHeadersTerms = compileTerms("\nrcpt to:", "\nmail from:", "\nvrfy ", "\nexpn ")

func hasMailCRLFCommand(p []byte) bool {
	if mailHeadersTerms.ContainsAny(p) {
		return true
	}
	if obfMailQuitPlan.HasAny(p) {
		return true
	}
	if containsMIMEFoldASCII(p, "capability") && containsMIMEFoldASCII(p, "fetch ") {
		return true
	}
	return false
}

func isArithmeticTemplateProbe(expr []byte) bool {
	// A substring in a larger input needs both wider numeric operands.
	return templateProduct(expr, 2)
}
