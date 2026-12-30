package secvec

import (
	"bytes"

	"math/bits"

	"unicode/utf8"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/asciispan"
	"github.com/yaklang/secvec/plans"
)

const (
	xmlBlockCDATA = iota
	xmlBlockComment
)

var (
	plaintextXMLPrefixPlan = mustBytePatternPlan(
		ragel.BytePattern{ID: 0, Text: "<?xml"},
		ragel.BytePattern{ID: 1, Text: "<soap"},
		ragel.BytePattern{ID: 2, Text: "<Envelope"},
	)
	xmlEntityDeclPlan = mustBytePatternPlan(
		ragel.BytePattern{ID: 0, Text: "<!ENTITY"},
		ragel.BytePattern{ID: 1, Text: "<!entity"},
	)
	xmlLeafMarkerPlan = mustBytePatternPlan(
		ragel.BytePattern{ID: 0, Text: ".."},
		ragel.BytePattern{ID: 1, Text: "://"},
		ragel.BytePattern{ID: 2, Text: "rO0AB"},
		ragel.BytePattern{ID: 3, Text: "H4sI"},
		ragel.BytePattern{ID: 4, Text: "gAS"},
		ragel.BytePattern{ID: 5, Text: "eJ"},
	)
	xmlDelimPlan = func() *ragel.DelimitedBlockPlan {
		p, err := ragel.CompileDelimitedBlockPlan(ragel.DelimitedBlockSpec{
			Rules: []ragel.DelimitedBlockRule{
				{ID: xmlBlockCDATA, Open: []byte("<![CDATA["), Close: []byte("]]>"), Mode: ragel.DelimitedUnwrap, BreakOnUnclosed: true},
				{ID: xmlBlockComment, Open: []byte("<!--"), Close: []byte("-->"), Mode: ragel.DelimitedStrip, BreakOnUnclosed: true},
			},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	tripleQuoteBytes = []byte{'"', '"', '"'}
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
	cm := plans.CharsetMedia().ClassifyString(contentType)
	switch {
	case (trim[0] == '{' && trim[len(trim)-1] == '}') || (trim[0] == '[' && trim[len(trim)-1] == ']'):
		return true
	case plaintextXMLPrefixPlan.MatchPrefix(trim) != 0:
		return true
	case len(trim) > 8 && trim[0] == '-' && trim[1] == '-' && cm&(1<<plans.CharsetMultipart) != 0:
		return true
	case cm&(1<<plans.CharsetForm) != 0 && bytes.IndexByte(sample, '=') > 0:
		return true
	default:
		return false
	}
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
			if (len(rem) >= 7 && string(rem[:7]) == "${jndi:") ||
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
				if raw[i+3] == 'V' && (!confirm || tailSerializedThreat(raw[i:], stats)) {
					return true
				}
			} else if (raw[i+1]|0x20) == 'o' && (raw[i+2]|0x20) == 'p' {
				if httpHasPrefixFold(raw[i:], "gopher://") {
					return true
				}
			}
		case 'r':
			if i+5 <= len(raw) && raw[i+1] == 'O' && raw[i+2] == '0' && raw[i+3] == 'A' && raw[i+4] == 'B' {
				return true
			}
		case 'H':
			// Base64 of gzip (1f 8b 08 00 -> H4sIA)
			if i+5 <= len(raw) && raw[i+1] == '4' && raw[i+2] == 's' && raw[i+3] == 'I' && raw[i+4] == 'A' && (!confirm || tailSerializedThreat(raw[i:], stats)) {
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
			if raw[i+1] == '6' && raw[i+2] == '9' && raw[i+3] == '.' && i+15 <= len(raw) && string(raw[i:i+15]) == "169.254.169.254" {
				return true
			}
		case '.':
			if raw[i+1] == '.' && (raw[i+2] == '/' || raw[i+2] == '\\') &&
				i+6 <= len(raw) && raw[i+3] == '.' && raw[i+4] == '.' && raw[i+5] == raw[i+2] {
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
					dn := decodePercentInto(win, decWin[:], true)
					if dn >= 8 {
						dec := decWin[:dn]
						if activeTailTag(dec) ||
							(bytes.IndexByte(dec, '\'') >= 0 && sentinelDecodedQueryTerms.ContainsAny(dec)) ||
							(findBytePair(dec, '$', '(') >= 0 && sentinelDecodedArgsTerms.ContainsAny(dec)) {
							return true
						}
					}
				}
				if rem[1] == '0' && rem[2] == '0' {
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
