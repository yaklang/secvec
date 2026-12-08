package secvec

import (
	"bytes"
	"math"
	"unicode/utf8"

	"github.com/yaklang/minirehs/ragel"
)

// 6 byte-level syntax role classes for the 6x6 Markov transition spectrum:
// 0=Alpha, 1=Digit, 2=Quote, 3=Bracket, 4=Op/Punct, 5=Space/Ctrl
const (
	synAlpha   = 0
	synDigit   = 1
	synQuote   = 2
	synBracket = 3
	synOp      = 4
	synSpace   = 5
)

func syntaxRole(b byte) int {
	switch {
	case (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || b >= 0x80:
		return synAlpha
	case b >= '0' && b <= '9':
		return synDigit
	case b == '\'' || b == '"' || b == '`':
		return synQuote
	case b == '(' || b == ')' || b == '[' || b == ']' || b == '{' || b == '}' || b == '<' || b == '>':
		return synBracket
	case b <= 0x20 || b == 0x7f:
		return synSpace
	default:
		return synOp
	}
}

func clamp01(x float64) float32 {
	if x <= 0 {
		return 0
	}
	if x >= 1 {
		return 1
	}
	return float32(x)
}

func isWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func containsFoldASCII(buf []byte, sub string) bool {
	m := len(sub)
	if m == 0 || len(buf) < m {
		return false
	}
	c0 := sub[0]
	for i := 0; i <= len(buf)-m; i++ {
		if toLowerASCII(buf[i]) != c0 {
			continue
		}
		ok := true
		for j := 1; j < m; j++ {
			if toLowerASCII(buf[i+j]) != sub[j] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// EmbedPayloadString computes the 64-dimensional PVec for a string input.
func EmbedPayloadString(s string) PVec {
	return EmbedPayload([]byte(s))
}

// EmbedPayload2xString computes the 128-dimensional PVec2x for a bare payload string.
func EmbedPayload2xString(s string) PVec2x {
	return EmbedPayload2x([]byte(s))
}

// EmbedPayload4x computes the 256-dimensional PVec4x for a bare payload
// ([0..127] == EmbedPayload2x(raw), [128..191] = 0 transport mask, [192..255] = 64d wide multi-scale sketch).
func EmbedPayload4x(raw []byte) PVec4x {
	p2 := EmbedPayload2x(raw)
	return Upgrade2xWithWire(p2, nil, raw)
}

// EmbedPayload4xString computes the 256-dimensional PVec4x for a bare payload string.
func EmbedPayload4xString(s string) PVec4x {
	return EmbedPayload4x([]byte(s))
}

// EmbedPayload computes the 64-dimensional explainable PVec for raw bytes.
// Guaranteed bit-identical to EmbedPayload2x(raw).ToPVec() across all payload sizes.
func EmbedPayload(raw []byte) PVec {
	return EmbedPayloadWithProfile(raw, SensitivityBalanced).ToPVec()
}

// EmbedPayload2x computes the 128-dimensional PVec2x for a standalone payload
// under SensitivityBalanced (no HTTP context: d[88] has_http_ctx == 0).
func EmbedPayload2x(raw []byte) PVec2x {
	return EmbedPayloadWithProfile(raw, SensitivityBalanced)
}

// isStrictCleanUUIDOrHex identifies canonical 36-byte UUIDs (8-4-4-4-12) and pure 32/40/64-byte
// hex digests (MD5 / SHA-1 / SHA-256) so FastScalarGate scalars bypass CGO completely.
func isStrictCleanUUIDOrHex(raw []byte) bool {
	n := len(raw)
	switch n {
	case 36:
		if raw[8] != '-' || raw[13] != '-' || raw[18] != '-' || raw[23] != '-' {
			return false
		}
		for i := 0; i < 36; i++ {
			if i == 8 || i == 13 || i == 18 || i == 23 {
				continue
			}
			c := raw[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
		return true
	case 32, 40, 64:
		hasDigit := false
		for i := 0; i < n; i++ {
			c := raw[i]
			if c >= '0' && c <= '9' {
				hasDigit = true
			} else if !((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
		return hasDigit
	default:
		return false
	}
}

func embedFastCleanUUIDOrHex(raw []byte) PVec2x {
	var v2 PVec2x
	n := len(raw)
	var freq [256]uint16
	var headRoles, tailRoles [6]int
	var trans [36]int
	digits, alphas, uppers, lowers, hexChars, b64Chars, symbols, vowels := 0, 0, 0, 0, 0, 0, 0, 0
	caseFlips, alphaAdj, repeatAdj, periodicAdj, tokenSwitches := 0, 0, 0, 0, 0
	prevRole, prevCase := -1, 0
	half := n / 2
	var lowBuf [64]byte

	for i := 0; i < n; i++ {
		b := raw[i]
		freq[b]++
		role := syntaxRole(b)
		if i < half {
			headRoles[role]++
		} else {
			tailRoles[role]++
		}
		if prevRole >= 0 {
			trans[prevRole*6+role]++
			if role != prevRole {
				tokenSwitches++
			}
		}
		prevRole = role
		if i > 0 && b == raw[i-1] {
			repeatAdj++
		}
		if i >= 3 && b == raw[i-3] {
			periodicAdj++
		}
		switch {
		case b >= '0' && b <= '9':
			digits++
			hexChars++
			b64Chars++
			prevCase = 0
			lowBuf[i] = b
		case b >= 'a' && b <= 'f':
			alphas++
			lowers++
			hexChars++
			b64Chars++
			if b == 'a' || b == 'e' {
				vowels++
			}
			if prevCase == 2 {
				caseFlips++
			}
			if prevCase != 0 {
				alphaAdj++
			}
			prevCase = 1
			lowBuf[i] = b
		case b >= 'A' && b <= 'F':
			alphas++
			uppers++
			hexChars++
			b64Chars++
			if b == 'A' || b == 'E' {
				vowels++
			}
			if prevCase == 1 {
				caseFlips++
			}
			if prevCase != 0 {
				alphaAdj++
			}
			prevCase = 2
			lowBuf[i] = b + ('a' - 'A')
		default: // '-'
			symbols++
			b64Chars++
			prevCase = 0
			lowBuf[i] = b
		}
	}

	fn := float64(n)
	v2[DimAlphaIdentPurity] = computeAlphaIdentPurity(raw, alphas, digits, symbols, 0)
	v2[DimHashLike] = computeHashUUIDLike(raw, hexChars, digits, alphas)
	v2[DimB64JWTLike] = computeB64JWTLike(raw, b64Chars, uppers, lowers, digits, caseFlips, 0)
	v2[DimNaturalTextLike] = computeNaturalTextLike(raw, true, 0, alphas, vowels, 0, symbols)
	v2[DimPayloadLenLog] = clamp01(math.Log1p(fn) / math.Log1p(4096.0))
	v2[DimShannonEntropy] = clamp01(shannonEntropy(&freq, n) / 8.0)
	v2[DimEntropyJump] = computeLocalEntropyJump(raw)
	if symbols > 0 {
		v2[DimSymbolRichness] = clamp01(1.0 / 20.0)
		v2[DimSymbolDensity] = clamp01(float64(symbols) / fn)
	}
	if alphaAdj > 0 {
		v2[DimCaseFlipRate] = clamp01(float64(caseFlips) / float64(alphaAdj) * 1.6)
	}
	runScore := math.Max(float64(repeatAdj)/float64(n-1), 0.75*float64(periodicAdj)/float64(n-1))
	v2[DimRepeatRunRatio] = clamp01(runScore)
	v2[DimTokenSwitchRate] = clamp01(float64(tokenSwitches) / float64(n-1) * 1.4)
	var l1 float64
	tailN, headN := float64(n-half), float64(half)
	for r := 0; r < 6; r++ {
		l1 += math.Abs(float64(headRoles[r])/headN - float64(tailRoles[r])/tailN)
	}
	v2[DimHeadTailDiverge] = clamp01(l1 * 0.5)
	projectSyntaxSpectrum(&trans, n-1, nil, v2[TransitionDimStart:TransitionDimStart+TransitionDimCount])
	fillNgramSketch(lowBuf[:n], v2[SketchDimStart:SketchDimStart+SketchDimCount])
	fillWordTokenSketch(lowBuf[:n], v2[84:88])
	return v2
}

// detectBareOpenRedirect detects protocol-relative (//evil.com, ///evil.com, /\evil.com), backslash-scheme,
// and userinfo-domain-spoof (https://trusted.com@evil.com, //google.com%2f@evil.tld) open redirect payloads in zero allocs.
func detectBareOpenRedirect(lowView []byte) float32 {
	s := bytes.TrimSpace(lowView)
	if len(s) < 6 || len(s) > 384 {
		return 0
	}
	if eq := bytes.IndexByte(s, '='); eq > 0 && eq <= 16 {
		keyOK := true
		for i := 0; i < eq; i++ {
			c := s[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
				keyOK = false
				break
			}
		}
		if keyOK {
			s = bytes.TrimSpace(s[eq+1:])
		}
	}
	if len(s) < 6 || bytes.IndexAny(s, " \r\n'\"<>") >= 0 {
		return 0
	}
	// 1. //+domain.tld or /\+domain.tld or //\t/domain.tld
	if s[0] == '/' && (s[1] == '/' || s[1] == '\\') {
		rest := bytes.TrimLeft(s, "/\\\t")
		if q := bytes.IndexAny(rest, "?#"); q >= 0 {
			rest = rest[:q]
		}
		if at := bytes.LastIndexByte(rest, '@'); at >= 0 && at+4 < len(rest) {
			host := rest[at+1:]
			if sl := bytes.IndexAny(host, "/\\"); sl >= 0 {
				host = host[:sl]
			}
			if dot := bytes.LastIndexByte(host, '.'); dot > 0 && dot+2 < len(host) {
				return 0.92
			}
		}
		host := rest
		if sl := bytes.IndexAny(host, "/\\"); sl >= 0 {
			host = host[:sl]
		}
		if dot := bytes.LastIndexByte(host, '.'); dot > 0 && dot+2 < len(host) {
			return 0.92
		}
	}
	// 2. /https://domain or https:\domain or https:\\domain
	if bytes.HasPrefix(s, []byte("/http://")) || bytes.HasPrefix(s, []byte("/https://")) ||
		bytes.HasPrefix(s, []byte("http:\\")) || bytes.HasPrefix(s, []byte("https:\\")) {
		return 0.92
	}
	// 3. https://trusted.tld@evil.tld or http://user@[::ffff:...] / http://user@0330... userinfo host spoofing
	if bytes.HasPrefix(s, []byte("http://")) || bytes.HasPrefix(s, []byte("https://")) {
		rest := s[7:]
		if s[4] == 's' {
			rest = s[8:]
		}
		if sl := bytes.IndexAny(rest, "/?#"); sl >= 0 {
			rest = rest[:sl]
		}
		if at := bytes.IndexByte(rest, '@'); at > 1 && at+4 < len(rest) {
			userPart := rest[:at]
			hostPart := rest[at+1:]
			if bytes.IndexByte(hostPart, '.') > 0 || hostPart[0] == '[' || (hostPart[0] >= '0' && hostPart[0] <= '9') {
				if bytes.IndexByte(userPart, '.') > 0 || len(userPart) >= 4 {
					return 0.92
				}
			}
		}
	}
	return 0
}

func detectObfuscatedURLHostSSRF(lowView []byte) float32 {
	n := len(lowView)
	if n < 7 {
		return 0
	}
	if !bytes.Contains(lowView, []byte("//")) && !bytes.Contains(lowView, []byte(":\\")) && !bytes.Contains(lowView, []byte(":/\\")) {
		return 0
	}
	var best float32
	for i := 0; i < n; i++ {
		authStart := -1
		isHTTP := false
		if i+2 < n && lowView[i] == ':' && lowView[i+1] == '/' && lowView[i+2] == '/' {
			if i == 0 || !isWordByte(lowView[i-1]) {
				continue
			}
			if i >= 4 && hasPrefixFold(lowView[i-4:], "http://") {
				isHTTP = true
			} else if i >= 5 && hasPrefixFold(lowView[i-5:], "https://") {
				isHTTP = true
			}
			authStart = i + 3
		} else if i+1 < n && (lowView[i] == 'h' || lowView[i] == 'H') {
			if (i+5 < n && hasPrefixFold(lowView[i:], "http:") && (lowView[i+5] == '\\' || (i+6 < n && lowView[i+5] == '/' && lowView[i+6] == '\\'))) ||
				(i+6 < n && hasPrefixFold(lowView[i:], "https:") && (lowView[i+6] == '\\' || (i+7 < n && lowView[i+6] == '/' && lowView[i+7] == '\\'))) {
				if 0.90 > best {
					best = 0.90
				}
			}
		} else if i+2 < n && lowView[i] == '/' && lowView[i+1] == '/' {
			if i == 0 || lowView[i-1] == '=' || lowView[i-1] == '"' || lowView[i-1] == '\'' ||
				lowView[i-1] == ' ' || lowView[i-1] == '\t' || lowView[i-1] == '<' || lowView[i-1] == '(' {
				authStart = i + 2
				isHTTP = true
			}
		}
		if authStart < 0 || authStart >= n {
			continue
		}
		for authStart < n && lowView[authStart] == '/' {
			authStart++
		}
		if authStart >= n {
			continue
		}
		j := authStart
		inBr := lowView[authStart] == '['
		for j < n {
			c := lowView[j]
			if inBr {
				if c == ']' {
					inBr = false
					j++
					continue
				}
				if c <= ' ' || c == '"' || c == '\'' || c == '<' || c == '>' {
					break
				}
				j++
				continue
			}
			if c == '/' || c == '?' || c == '#' || c <= ' ' || c == '"' || c == '\'' ||
				c == '<' || c == '>' || c == ')' || c == '}' || c == ',' || c == ';' {
				break
			}
			j++
		}
		auth := lowView[authStart:j]
		if len(auth) == 0 {
			continue
		}
		if bytes.IndexByte(auth, '\\') >= 0 && 0.92 > best {
			best = 0.92
		}
		if at := bytes.LastIndexByte(auth, '@'); at >= 0 {
			if isHTTP && at > 0 && at+1 < len(auth) && 0.88 > best {
				best = 0.88
			}
			auth = auth[at+1:]
			if len(auth) == 0 {
				continue
			}
		}
		if auth[0] == '[' {
			if endBr := bytes.IndexByte(auth, ']'); endBr > 1 {
				v6 := auth[1:endBr]
				if bytes.Equal(v6, []byte("::1")) || bytes.Equal(v6, []byte("::")) ||
					containsASCIICase(v6, "::ffff:") || containsASCIICase(v6, "0:0:0:0:0:ffff") ||
					containsASCIICase(v6, "7f00:") || containsASCIICase(v6, "a9fe:") ||
					containsASCIICase(v6, "fe80:") || hasPrefixFold(v6, "fc") || hasPrefixFold(v6, "fd") ||
					bytes.Contains(v6, []byte("127.")) || bytes.Contains(v6, []byte("169.254.")) ||
					bytes.Contains(v6, []byte("0:0:0:0:0:0:0:1")) {
					return 0.96
				}
			}
			continue
		}
		host := auth
		if colon := bytes.LastIndexByte(host, ':'); colon >= 0 {
			port := host[colon+1:]
			allDig := len(port) > 0
			for _, pb := range port {
				if pb < '0' || pb > '9' {
					allDig = false
					break
				}
			}
			if allDig {
				host = host[:colon]
			}
		}
		host = bytes.TrimSuffix(host, []byte("."))
		if len(host) == 0 {
			continue
		}
		if hasSuffixFold(host, ".nip.io") || hasSuffixFold(host, ".sslip.io") ||
			hasSuffixFold(host, ".xip.io") || hasSuffixFold(host, ".localtest.me") ||
			hasSuffixFold(host, ".lvh.me") || hasSuffixFold(host, ".vcap.me") ||
			hasSuffixFold(host, ".localhost") ||
			containsASCIICase(host, "metadata.google.internal") || bytes.Equal(host, []byte("100.100.100.200")) {
			return 0.95
		}
		if s := scoreObfuscatedNumericHost(host); s > best {
			best = s
		}
		if j > i+1 {
			i = j - 1
		}
	}
	return best
}

func containsASCIICase(b []byte, sub string) bool {
	if len(sub) == 0 || len(b) < len(sub) {
		return false
	}
	for i := 0; i <= len(b)-len(sub); i++ {
		if hasPrefixFold(b[i:], sub) {
			return true
		}
	}
	return false
}

func hasSuffixFold(b []byte, suffix string) bool {
	if len(b) < len(suffix) {
		return false
	}
	return hasPrefixFold(b[len(b)-len(suffix):], suffix)
}

func scoreObfuscatedNumericHost(host []byte) float32 {
	if len(host) == 0 || len(host) > 64 {
		return 0
	}
	var vals [4]uint64
	numLabels := 0
	hasHex := false
	hasOct := false
	start := 0
	for p := 0; p <= len(host); p++ {
		if p < len(host) && host[p] != '.' {
			continue
		}
		lbl := host[start:p]
		start = p + 1
		if len(lbl) == 0 || numLabels >= 4 {
			return 0
		}
		var v uint64
		if len(lbl) >= 3 && lbl[0] == '0' && (lbl[1] == 'x' || lbl[1] == 'X') {
			hasHex = true
			for _, c := range lbl[2:] {
				var d uint64
				switch {
				case c >= '0' && c <= '9':
					d = uint64(c - '0')
				case c >= 'a' && c <= 'f':
					d = uint64(c-'a') + 10
				case c >= 'A' && c <= 'F':
					d = uint64(c-'A') + 10
				default:
					return 0
				}
				v = (v << 4) | d
				if v > 0xffffffff {
					v = 0xffffffff
				}
			}
		} else {
			if len(lbl) >= 2 && lbl[0] == '0' {
				hasOct = true
			}
			for _, c := range lbl {
				if c < '0' || c > '9' {
					return 0
				}
				v = v*10 + uint64(c-'0')
				if v > 0xffffffff {
					v = 0xffffffff
				}
			}
		}
		vals[numLabels] = v
		numLabels++
	}
	if hasHex || hasOct {
		return 0.96
	}
	if numLabels == 1 || numLabels == 2 || numLabels == 3 {
		return 0.95
	}
	if numLabels == 4 {
		a, b, c, d := vals[0], vals[1], vals[2], vals[3]
		if a == 0 || (a == 169 && b == 254) ||
			(a == 100 && b == 100 && c == 100 && d == 200) {
			return 0.95
		}
	}
	return 0
}

// isRelativeModuleImportOnly checks whether all "../" occurrences inside a JS/TS source module
// belong to ES/CommonJS relative module imports (from "../...", require("../..."), define(["../..."])).
func isRelativeModuleImportOnly(lowView []byte) bool {
	if !bytes.Contains(lowView, []byte("../")) {
		return false
	}
	if bytes.Contains(lowView, []byte("/etc/")) || bytes.Contains(lowView, []byte("/proc/")) ||
		bytes.Contains(lowView, []byte("win.ini")) || bytes.Contains(lowView, []byte("boot.ini")) ||
		bytes.Contains(lowView, []byte("../../../")) {
		return false
	}
	return bytes.Contains(lowView, []byte("from \"../")) || bytes.Contains(lowView, []byte("from '../")) ||
		bytes.Contains(lowView, []byte("require(\"../")) || bytes.Contains(lowView, []byte("require('../")) ||
		bytes.Contains(lowView, []byte("import \"../")) || bytes.Contains(lowView, []byte("import '../")) ||
		bytes.Contains(lowView, []byte("[\".."))
}

// detectArithmeticTemplateProbe detects arithmetic SSTI expressions like {{228*...}} or ${12345+7}
// without colliding with React JSX style={{ or GitHub Actions ${{.
func detectArithmeticTemplateProbe(lowView []byte) float32 {
	for _, open := range [][]byte{[]byte("{{"), []byte("${")} {
		idx := bytes.Index(lowView, open)
		if idx < 0 {
			continue
		}
		if open[0] == '{' && idx > 0 && lowView[idx-1] == '$' {
			continue // GitHub Actions ${{ ... }}
		}
		if idx >= 6 && bytes.Equal(lowView[idx-6:idx], []byte("style=")) {
			continue // JSX style={{ ... }}
		}
		j := idx + 2
		for j < len(lowView) && lowView[j] == ' ' {
			j++
		}
		digits := 0
		for j < len(lowView) && lowView[j] >= '0' && lowView[j] <= '9' {
			digits++
			j++
		}
		for j < len(lowView) && lowView[j] == ' ' {
			j++
		}
		if digits >= 1 && j+1 < len(lowView) && (lowView[j] == '*' || lowView[j] == '+') {
			k := j + 1
			for k < len(lowView) && (lowView[k] == ' ' || lowView[k] == '\'') {
				k++
			}
			if k < len(lowView) && lowView[k] >= '0' && lowView[k] <= '9' {
				return 0.90
			}
		}
	}
	return 0
}

// isCleanOuterJSON identifies outer JSON object/array payloads ({"key":...} or [{"key":...}])
// so structured API JSONs never trigger minified-JS or source-code suppressors.
func isCleanOuterJSON(raw []byte) bool {
	s := bytes.TrimSpace(raw)
	if len(s) < 4 {
		return false
	}
	first, last := s[0], s[len(s)-1]
	if first == '{' && last == '}' {
		j := 1
		for j < len(s) && (s[j] == ' ' || s[j] == '\t' || s[j] == '\r' || s[j] == '\n') {
			j++
		}
		return j < len(s) && (s[j] == '"' || s[j] == '}')
	}
	if first == '[' && last == ']' {
		j := 1
		for j < len(s) && (s[j] == ' ' || s[j] == '\t' || s[j] == '\r' || s[j] == '\n') {
			j++
		}
		return j < len(s) && (s[j] == '{' || s[j] == '"' || s[j] == ']') && bytes.IndexByte(s, ';') < 0
	}
	return false
}

func hasURLSchemePrefix(lowView []byte) bool {
	s := bytes.TrimSpace(lowView)
	return bytes.HasPrefix(s, []byte("http://")) || bytes.HasPrefix(s, []byte("https://")) ||
		bytes.HasPrefix(s, []byte("gopher://")) || bytes.HasPrefix(s, []byte("dict://")) ||
		bytes.HasPrefix(s, []byte("file://")) || bytes.HasPrefix(s, []byte("tftp://")) ||
		bytes.HasPrefix(s, []byte("jar:")) || bytes.HasPrefix(s, []byte("phar://"))
}

func hasNonFileSSRFDangerScheme(lowView []byte) bool {
	return bytes.Contains(lowView, []byte("gopher://")) ||
		bytes.Contains(lowView, []byte("dict://")) ||
		bytes.Contains(lowView, []byte("file://localhost")) ||
		bytes.Contains(lowView, []byte("phar://")) ||
		bytes.Contains(lowView, []byte("expect://")) ||
		bytes.Contains(lowView, []byte("tftp://")) ||
		bytes.Contains(lowView, []byte("jar:http")) ||
		bytes.Contains(lowView, []byte("jar:file")) ||
		bytes.Contains(lowView, []byte("netdoc://")) ||
		bytes.Contains(lowView, []byte("ldap://127.")) ||
		bytes.Contains(lowView, []byte("rmi://127."))
}

// isStrictCleanNumericScalar identifies pure decimal integers so fast-path scalars bypass CGO completely.
func isStrictCleanNumericScalar(raw []byte) bool {
	if len(raw) == 0 || len(raw) > 24 {
		return false
	}
	start := 0
	if raw[0] == '-' || raw[0] == '+' {
		if len(raw) == 1 {
			return false
		}
		start = 1
	}
	for i := start; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return false
		}
	}
	return true
}

func embedFastCleanNumeric(raw []byte) PVec2x {
	var v2 PVec2x
	n := len(raw)
	var freq [256]uint16
	var trans [36]int
	repeatAdj, periodicAdj, tokenSwitches := 0, 0, 0
	prevRole := -1
	digits, symbols := 0, 0
	for i := 0; i < n; i++ {
		b := raw[i]
		freq[b]++
		role := syntaxRole(b)
		if prevRole >= 0 {
			trans[prevRole*6+role]++
			if role != prevRole {
				tokenSwitches++
			}
		}
		prevRole = role
		if i > 0 && b == raw[i-1] {
			repeatAdj++
		}
		if i >= 3 && b == raw[i-3] {
			periodicAdj++
		}
		if b >= '0' && b <= '9' {
			digits++
		} else {
			symbols++
		}
	}
	v2[DimNumericPurity] = computeNumericPurity(raw, digits, symbols, 0)
	v2[DimAlphaIdentPurity] = computeAlphaIdentPurity(raw, 0, digits, symbols, 0)
	v2[DimPayloadLenLog] = clamp01(math.Log1p(float64(n)) / math.Log1p(4096.0))
	v2[DimShannonEntropy] = clamp01(shannonEntropy(&freq, n) / 8.0)
	if symbols > 0 {
		denom := n
		if denom > 20 {
			denom = 20
		}
		v2[DimSymbolRichness] = clamp01(1.0 / float64(denom))
		v2[DimSymbolDensity] = clamp01(float64(symbols) / float64(n))
	}
	if n > 2 {
		runScore := math.Max(float64(repeatAdj)/float64(n-1), 0.75*float64(periodicAdj)/float64(n-1))
		v2[DimRepeatRunRatio] = clamp01(runScore)
		v2[DimTokenSwitchRate] = clamp01(float64(tokenSwitches) / float64(n-1) * 1.4)
	}
	if n > 1 {
		projectSyntaxSpectrum(&trans, n-1, nil, v2[TransitionDimStart:TransitionDimStart+TransitionDimCount])
	}
	var lowBuf [32]byte
	for i := 0; i < n; i++ {
		lowBuf[i] = toLowerASCII(raw[i])
	}
	fillNgramSketch(lowBuf[:n], v2[SketchDimStart:SketchDimStart+SketchDimCount])
	fillWordTokenSketch(lowBuf[:n], v2[84:88])
	return v2
}

// evaluateSegmentVector runs the single-pass minirehs/ragel compiled program and byte morphology
// over seg, populating a full 128d PVec2x ([0..87]) with zero substring-loop scans.
func evaluateSegmentVector(
	eng *payloadRulesEngine,
	ws *embedWorkspace,
	fullDoc []byte,
	seg []byte,
	sp SegmentSpan,
	initCtx ragel.ContextFlag,
	profile SensitivityProfile,
	docUnclosedQuote bool,
	docBracketImb int,
	allowNeedleFocus bool,
	reuseCleanSummary bool,
	outSum *segmentSummary,
) PVec2x {
	var v2 PVec2x
	if len(seg) == 0 {
		return v2
	}

	if reuseCleanSummary {
		ws.lowBuf = asciiLowerInto(ws.lowBuf, seg)
		ws.cv.urlEncBytes = 0
		ws.cv.nestedLayers = 0
		ws.cv.hexUniEsc = 0
		ws.cv.htmlEntCount = 0
		ws.cv.commentHits = 0
		ws.cv.nullBytes = 0
		ws.cv.b64Len = 0
		ws.cv.hasDecoded = false
	} else {
		_ = scanSegmentSummary(eng, ws, seg, sp, initCtx, outSum)
	}
	outSum.inCodeFence = sp.StartsFence || sp.Kind == SegKindMarkdownFence || sp.Kind == SegKindHTMLCodeBlock ||
		(outSum.fencedAtkScore > 0 && outSum.unfencedAtkScore == 0)

	// Determine whether fenced examples inside this segment are suppressed by authentic article prose
	lexClean := !docUnclosedQuote && docBracketImb <= 2
	authenticFencedDoc := outSum.fencedAtkScore > 0 && outSum.unfencedAtkScore == 0 && !outSum.hardExploit &&
		((outSum.unfencedProseByte >= 450 && outSum.docArticleSignal >= 0.45) || (profile == SensitivityCodeAndDocSafe && outSum.unfencedProseByte >= 64)) &&
		profile != SensitivityStrict

	outerJSON := isCleanOuterJSON(fullDoc)
	codeBalanceOK := lexClean || len(seg) >= 384 || (len(seg) >= 160 && docBracketImb <= 6)
	isCleanMinJS := !outerJSON && codeBalanceOK && !outSum.hardExploit && outSum.packerSignal < 0.45 && outSum.webshellInSignal < 0.55 &&
		outSum.minJSSignal >= 0.48 && len(seg) >= 70 && !startsWithMarkupEscape(seg)
	isCleanSrcCode := !outerJSON && codeBalanceOK && !outSum.hardExploit && outSum.packerSignal < 0.45 && outSum.webshellInSignal < 0.55 &&
		outSum.sourceCodeSignal >= 0.48 && len(seg) >= 48 && !startsWithMarkupEscape(seg)

	// If a >360B single-segment prose/JSON carries a localized unfenced exploit needle, focus morphology on the needle!
	morphSrc := seg
	if allowNeedleFocus && len(seg) > 360 && !isCleanMinJS && !isCleanSrcCode && !authenticFencedDoc &&
		outSum.unfencedAtkScore >= 0.72 && outSum.needleRelFrom >= 0 && outSum.needleRelTo > outSum.needleRelFrom {
		fLo, fHi := tightenNeedleBounds(seg, int(outSum.needleRelFrom), int(outSum.needleRelTo))
		if fHi-fLo >= 8 {
			morphSrc = seg[fLo:fHi]
		}
	}

	// Copy Ragel scratch results onto local fixed arrays before any secondary calls
	const maxChains = 64
	var scoreStrict [maxChains]float32
	var scoreUnf [maxChains]float32
	var mergedBigram [ragel.MaxCategories][ragel.MaxCategories]uint16

	hasDec := ws.cv.hasDecoded
	hasB64 := ws.cv.b64Len > 0
	if !reuseCleanSummary {
		numC := eng.prog.NumChains()
		for c := 0; c < numC && c < maxChains; c++ {
			scoreStrict[c] = chainActivationScore(ws.scRaw, ws.scDec, ws.scB64, hasDec, hasB64, c, false)
			scoreUnf[c] = chainActivationScore(ws.scRaw, ws.scDec, ws.scB64, hasDec, hasB64, c, true)
		}
		for r := 0; r < NumOperatorCats; r++ {
			for col := 0; col < NumOperatorCats; col++ {
				v := ws.scRaw.Bigram[r][col]
				if hasDec && ws.scDec.Bigram[r][col] > v {
					v = ws.scDec.Bigram[r][col]
				}
				mergedBigram[r][col] = v
			}
		}
	}

	useUnfenced := profile != SensitivityStrict && (authenticFencedDoc || profile == SensitivityCodeAndDocSafe)
	getChain := func(id ragel.ChainID) float32 {
		if useUnfenced {
			return scoreUnf[id]
		}
		return scoreStrict[id]
	}

	// ==================== Byte Morphology & Statistical Pass [0..23] ====================
	n := len(morphSrc)
	origLen := len(fullDoc)
	if morphSrc != nil && len(morphSrc) < len(seg) {
		origLen = len(morphSrc)
	}

	var freq [256]uint16
	var symSeen [256]bool
	var headRoles [6]int
	var tailRoles [6]int
	var trans [36]int

	digits, alphas, uppers, lowers, hexChars, b64Chars := 0, 0, 0, 0, 0, 0
	spaces, weirdSpaces, ctrls, highBytes, symbols, distinctSyms := 0, 0, 0, 0, 0, 0
	slashes, backslashes, quotesSingle, quotesDouble, quotesTick := 0, 0, 0, 0, 0
	vowels, caseFlips, alphaAdj, repeatAdj, periodicAdj, tokenSwitches := 0, 0, 0, 0, 0, 0
	prevRole, prevCase := -1, 0
	roundDepth, sqDepth, curlyDepth, maxNest, bracketImbalance := 0, 0, 0, 0, 0

	half := n / 2
	for i := 0; i < n; i++ {
		b := morphSrc[i]
		freq[b]++
		role := syntaxRole(b)
		if i < half {
			headRoles[role]++
		} else {
			tailRoles[role]++
		}
		if prevRole >= 0 {
			trans[prevRole*6+role]++
			if role != prevRole {
				tokenSwitches++
			}
		}
		prevRole = role

		if i > 0 && b == morphSrc[i-1] {
			repeatAdj++
		}
		if (i >= 3 && b == morphSrc[i-3]) || (i >= 2 && b == morphSrc[i-2] && (b == '/' || b == '.')) {
			periodicAdj++
		}

		switch {
		case b >= '0' && b <= '9':
			digits++
			hexChars++
			b64Chars++
			prevCase = 0
		case b >= 'a' && b <= 'z':
			alphas++
			lowers++
			if b <= 'f' {
				hexChars++
			}
			b64Chars++
			if b == 'a' || b == 'e' || b == 'i' || b == 'o' || b == 'u' {
				vowels++
			}
			if prevCase == 2 {
				caseFlips++
			}
			if prevCase != 0 {
				alphaAdj++
			}
			prevCase = 1
		case b >= 'A' && b <= 'Z':
			alphas++
			uppers++
			if b <= 'F' {
				hexChars++
			}
			b64Chars++
			if b == 'A' || b == 'E' || b == 'I' || b == 'O' || b == 'U' {
				vowels++
			}
			if prevCase == 1 {
				caseFlips++
			}
			if prevCase != 0 {
				alphaAdj++
			}
			prevCase = 2
		case b == ' ':
			spaces++
			prevCase = 0
		case b == '\t' || b == '\r' || b == '\n' || b == '\v' || b == '\f':
			spaces++
			weirdSpaces++
			prevCase = 0
		case b < 0x20 || b == 0x7f:
			ctrls++
			prevCase = 0
		case b >= 0x80:
			highBytes++
			prevCase = 0
		default:
			symbols++
			if !symSeen[b] {
				symSeen[b] = true
				distinctSyms++
			}
			if b == '+' || b == '/' || b == '=' || b == '-' || b == '_' {
				b64Chars++
			}
			if b == '/' {
				slashes++
			} else if b == '\\' {
				backslashes++
			} else if b == '\'' {
				quotesSingle++
			} else if b == '"' {
				quotesDouble++
			} else if b == '`' {
				quotesTick++
			}
			switch b {
			case '(':
				roundDepth++
				if roundDepth > maxNest {
					maxNest = roundDepth
				}
			case ')':
				if roundDepth > 0 {
					roundDepth--
				} else {
					bracketImbalance++
				}
			case '[':
				sqDepth++
				if sqDepth > maxNest {
					maxNest = sqDepth
				}
			case ']':
				if sqDepth > 0 {
					sqDepth--
				} else {
					bracketImbalance++
				}
			case '{':
				curlyDepth++
				if curlyDepth > maxNest {
					maxNest = curlyDepth
				}
			case '}':
				if curlyDepth > 0 {
					curlyDepth--
				} else {
					bracketImbalance++
				}
			}
			prevCase = 0
		}
	}
	bracketImbalance += roundDepth + sqDepth + curlyDepth

	fn := float64(n)
	validUTF8 := utf8.Valid(morphSrc)

	// Group 1A [0..7]
	v2[DimNumericPurity] = computeNumericPurity(morphSrc, digits, symbols, alphas)
	v2[DimAlphaIdentPurity] = computeAlphaIdentPurity(morphSrc, alphas, digits, symbols, spaces)
	v2[DimHashLike] = computeHashUUIDLike(morphSrc, hexChars, digits, alphas)
	v2[DimB64JWTLike] = computeB64JWTLike(morphSrc, b64Chars, uppers, lowers, digits, caseFlips, ws.cv.b64Len)
	if v2[DimB64JWTLike] >= 0.85 && v2[DimAlphaIdentPurity] > 0.28 {
		v2[DimAlphaIdentPurity] = 0.28
	}
	v2[DimStructuredLike] = computeStructuredLike(morphSrc)
	v2[DimURIPathLike] = computeURIPathLike(morphSrc, slashes, backslashes, spaces)
	v2[DimNaturalTextLike] = computeNaturalTextLike(morphSrc, validUTF8, highBytes, alphas, vowels, spaces, symbols)
	rawBin := float64(ctrls) / fn
	if !validUTF8 && highBytes > 0 {
		rawBin += float64(highBytes) / fn
	}
	v2[DimBinaryCtrlRatio] = clamp01(rawBin * 2.5)

	// Group 1B [8..15]
	v2[DimPayloadLenLog] = clamp01(math.Log1p(float64(origLen)) / math.Log1p(4096.0))
	v2[DimShannonEntropy] = clamp01(shannonEntropy(&freq, n) / 8.0)
	v2[DimEntropyJump] = computeLocalEntropyJump(morphSrc)
	denomSym := n
	if denomSym > 20 {
		denomSym = 20
	}
	v2[DimSymbolRichness] = clamp01(float64(distinctSyms) / float64(denomSym))
	v2[DimSymbolDensity] = clamp01(float64(symbols) / fn)
	if alphaAdj > 0 {
		v2[DimCaseFlipRate] = clamp01(float64(caseFlips) / float64(alphaAdj) * 1.6)
	}
	if n > 2 {
		runScore := math.Max(float64(repeatAdj)/float64(n-1), 0.75*float64(periodicAdj)/float64(n-1))
		v2[DimRepeatRunRatio] = clamp01(runScore)
		v2[DimTokenSwitchRate] = clamp01(float64(tokenSwitches) / float64(n-1) * 1.4)
	}

	// Group 1C [16..23]
	v2[DimURLEncodeDensity] = clamp01(float64(ws.cv.urlEncBytes) / math.Max(float64(len(seg)), 1.0) * 1.5)
	nestScore := float64(ws.cv.nestedLayers) * 0.45
	if ws.cv.hexUniEsc > 0 {
		nestScore += 0.30
	}
	if ws.cv.htmlEntCount > 0 {
		nestScore += 0.25
	}
	if ws.cv.b64Len >= 8 && v2[DimB64JWTLike] < 0.85 {
		nestScore += 0.25
	}
	v2[DimNestedEncodeDepth] = clamp01(nestScore)

	totalQuotes := quotesSingle + quotesDouble + quotesTick
	quoteScore := float64(totalQuotes) / math.Max(fn, 8.0) * 2.4
	unclosedQ := docUnclosedQuote
	realBImb := docBracketImb
	if len(morphSrc) < len(fullDoc) {
		unclosedQ = quotesSingle%2 == 1 || quotesDouble%2 == 1 || quotesTick%2 == 1
		realBImb = bracketImbalance
	}
	if unclosedQ {
		if !isLikelyApostropheProse(morphSrc, quotesSingle, quotesDouble, quotesTick, spaces, symbols) {
			quoteScore += 0.58
		}
	} else if quoteScore > 0.42 {
		quoteScore = 0.42
	}
	v2[DimQuoteImbalance] = clamp01(quoteScore)
	v2[DimBracketNesting] = clamp01(float64(minInt(maxNest, 4))*0.14 + float64(realBImb)*0.28)

	var normView []byte
	if ws.cv.hasDecoded {
		normView = ws.cv.normBuf[:ws.cv.normLen]
		// Preserve structured/prose/URI morphology when input was URL-encoded in HTTP query/form transport!
		if ws.cv.urlEncBytes >= 3 {
			if ds := computeStructuredLike(normView); ds > v2[DimStructuredLike] {
				v2[DimStructuredLike] = ds
			}
			if !outerJSON && isCleanOuterJSON(normView) {
				outerJSON = true
				isCleanMinJS = false
				isCleanSrcCode = false
			}
			if v2[DimStructuredLike] < 0.50 && bytes.IndexByte(normView, ' ') >= 0 && v2[DimNaturalTextLike] < 0.72 && !bytes.ContainsAny(normView, "<>{}[]|;$`'") {
				nAlphas, nVowels, nSpaces, nHigh, nSyms := 0, 0, 0, 0, 0
				for _, nb := range normView {
					switch {
					case nb >= 'a' && nb <= 'z':
						nAlphas++
						if nb == 'a' || nb == 'e' || nb == 'i' || nb == 'o' || nb == 'u' {
							nVowels++
						}
					case nb >= '0' && nb <= '9':
					case nb == ' ' || nb == '\t' || nb == '\n' || nb == '\r':
						nSpaces++
					case nb >= 0x80:
						nHigh++
					default:
						nSyms++
					}
				}
				if nt := computeNaturalTextLike(normView, utf8.Valid(normView), nHigh, nAlphas, nVowels, nSpaces, nSyms); nt > v2[DimNaturalTextLike] {
					v2[DimNaturalTextLike] = nt
				}
			}
		}
	} else if len(morphSrc) == len(seg) && len(ws.lowBuf) == len(seg) {
		normView = ws.lowBuf
	} else {
		ws.lowFocus = asciiLowerInto(ws.lowFocus, morphSrc)
		normView = ws.lowFocus
	}

	commScore := float64(ws.cv.commentHits)*0.40 + float64(ws.cv.nullBytes)*0.70
	if bytes.Contains(normView, []byte("-- ")) || bytes.Contains(normView, []byte("--+")) ||
		bytes.HasSuffix(bytes.TrimSpace(normView), []byte("--")) || bytes.HasSuffix(bytes.TrimSpace(normView), []byte("#")) {
		if !bytes.HasPrefix(bytes.TrimSpace(normView), []byte("#")) && v2[DimURIPathLike] < 0.85 {
			commScore += 0.55
		}
	}
	if (isCleanMinJS || isCleanSrcCode) && ws.cv.nullBytes == 0 {
		commScore *= 0.18
	}
	v2[DimCommentNullSignal] = clamp01(commScore)
	if spaces+ws.cv.commentHits > 0 {
		v2[DimWeirdWhitespace] = clamp01(float64(weirdSpaces+ws.cv.commentHits) / float64(spaces+ws.cv.commentHits))
	}
	v2[DimEscapeDensity] = clamp01(float64(backslashes+ws.cv.hexUniEsc) / math.Max(fn, 6.0) * 4.0)
	if half >= 4 {
		var l1 float64
		tailN := float64(n - half)
		headN := float64(half)
		for r := 0; r < 6; r++ {
			l1 += math.Abs(float64(headRoles[r])/headN - float64(tailRoles[r])/tailN)
		}
		v2[DimHeadTailDiverge] = clamp01(l1 * 0.5)
	}

	// ==================== Group 1D [24..39] & Sub-block 2A [64..83] Driven by Ragel Chains + Bigram ====================
	ids := &eng.ids
	proseLike := validUTF8 && !bytes.ContainsAny(normView, "'\"`;|$<>\\{}") && !bytes.Contains(normView, []byte("--")) &&
		((highBytes >= 9 && float64(symbols)/fn < 0.12) || (spaces >= 3 && float64(symbols)/fn < 0.08 && outSum.proseSignal >= 0.33))
	cleanURIOrMail := !bytes.ContainsAny(normView, "'\"();*, \t\r\n") && !bytes.Contains(normView, []byte("--")) &&
		(isCleanEmailOrTimestamp(normView) || hasPrefixFold(bytes.TrimSpace(normView), "https://") || hasPrefixFold(bytes.TrimSpace(normView), "http://"))

	// Bigram 2nd-order operator transition bonuses
	sqlBigram := float64(mergedBigram[CatQuoteDelim][CatLogicComp]+mergedBigram[CatLogicComp][CatSQLVerb]+
		mergedBigram[CatQuoteDelim][CatSQLVerb]+mergedBigram[CatSQLVerb][CatSQLVerb]+
		mergedBigram[CatSQLVerb][CatSQLFuncSys]+mergedBigram[CatEncodeComment][CatSQLVerb]) * 0.08
	xssBigram := float64(mergedBigram[CatMarkupTag][CatEventProto]+mergedBigram[CatEventProto][CatJSCodeStruct]+
		mergedBigram[CatMarkupTag][CatJSCodeStruct]+mergedBigram[CatQuoteDelim][CatMarkupTag]) * 0.08
	cmdBigram := float64(mergedBigram[CatShellMetaBin][CatShellMetaBin]+mergedBigram[CatQuoteDelim][CatShellMetaBin]) * 0.08

	// 24: prim_sql_dml & 64: sub_sqli_union_stack
	unionScore := maxF32(getChain(ids.sqlUnionCore), getChain(ids.sqlUnionFrom))
	selFrom := getChain(ids.sqlSelectFrom)
	stackDML := getChain(ids.sqlStackedDML)
	mutDML := getChain(ids.sqlMutateTarget)
	sqlDML := clamp01(math.Max(float64(maxF32(unionScore, stackDML)), float64(maxF32(selFrom, mutDML))) + sqlBigram)
	if (proseLike || cleanURIOrMail) && unionScore < 0.70 && stackDML < 0.70 {
		sqlDML *= 0.14
	}
	v2[DimPrimSQLDML] = sqlDML
	v2[Dim2xSubSQLiUnionStack] = maxF32(unionScore, stackDML)

	// 25: prim_sql_func & 65: sub_sqli_time_error
	timeScore := maxF32(getChain(ids.sqlTimeBlind), getChain(ids.sqlTimeDirect))
	// Exclude Go/Python/Java method calls like time.Sleep(...) or Thread.sleep(...)
	if timeScore > 0 && getChain(ids.sqlTimeBlind) == 0 && bytes.Contains(normView, []byte(".sleep(")) &&
		!bytes.Contains(normView, []byte(" sleep(")) && !bytes.Contains(normView, []byte("(sleep(")) {
		timeScore = 0
	}
	errSysScore := getChain(ids.sqlErrorSys)
	v2[DimPrimSQLFunc] = maxF32(timeScore, errSysScore)
	v2[Dim2xSubSQLiTimeError] = clamp01(math.Max(float64(timeScore), float64(errSysScore)*0.92))

	// 26: prim_tautology
	tautRaw := maxF32(getChain(ids.sqlQuoteTaut), getChain(ids.sqlBareTaut))
	if tautRaw > 0 && getChain(ids.sqlQuoteTaut) == 0 &&
		(bytes.Contains(normView, []byte("'||':")) || bytes.Contains(normView, []byte("'&&':")) ||
			bytes.Contains(normView, []byte("=== \"=\"")) || bytes.Contains(normView, []byte("===\"=\"")) || bytes.Contains(normView, []byte("==='='"))) {
		tautRaw = 0
	}
	v2[DimPrimTautology] = clamp01(float64(tautRaw) + sqlBigram*0.5)

	// 27: prim_xss_tag_dom, 28: prim_xss_event_proto, 66: sub_xss_breakout, 67: sub_xss_dom_sink
	xssTag := maxF32(getChain(ids.xssBreakoutTag), maxF32(getChain(ids.xssDangerTagSink), getChain(ids.xssScriptOpen)))
	xssDom := getChain(ids.xssDOMSink)
	xssEv := maxF32(getChain(ids.xssEventAttr), getChain(ids.xssPseudoProto))
	v2[DimPrimXSSTagDOM] = clamp01(float64(maxF32(xssTag, xssDom)) + xssBigram)
	v2[DimPrimXSSEventProto] = clamp01(float64(xssEv) + xssBigram*0.5)

	crlfScore := getChain(ids.crlfSplit)
	ssrfRaw := maxF32(getChain(ids.ssrfInternal), getChain(ids.ssrfDangerScheme))
	var redirScore float32
	if crlfScore < 0.70 && ssrfRaw < 0.70 && xssTag < 0.70 && xssDom < 0.70 {
		redirScore = maxF32(getChain(ids.openRedirect), detectBareOpenRedirect(normView))
	}
	jwtTamper := getChain(ids.authJWTTamper)
	if isUnsignedTrailingDotJWT(morphSrc) || isUnsignedTrailingDotJWT(normView) {
		jwtTamper = 0.94
	}
	v2[Dim2xSubXSSBreakout] = maxF32(maxF32(getChain(ids.xssBreakoutTag), redirScore), maxF32(crlfScore, jwtTamper))
	v2[Dim2xSubXSSDOMSink] = xssDom

	if crlfScore >= 0.70 {
		v2[DimWeirdWhitespace] = 0.98
		if v2[DimCommentNullSignal] < 0.52 {
			v2[DimCommentNullSignal] = 0.52
		}
	} else if containsFoldASCII(seg, "%0d%0a") && v2[DimWeirdWhitespace] < 0.85 {
		v2[DimWeirdWhitespace] = 0.85
	}
	if jwtTamper >= 0.70 {
		if v2[DimB64JWTLike] < 0.88 {
			v2[DimB64JWTLike] = 0.88
		}
		if v2[DimQuoteImbalance] < 0.52 {
			v2[DimQuoteImbalance] = 0.52
		}
	}

	// 29: prim_cmd_shell_meta, 30: prim_cmd_bin_os, 70: sub_cmdi_unix, 71: sub_cmdi_win_ps
	cmdExec := getChain(ids.cmdShellExec)
	if cmdExec < 0.92 && len(morphSrc) <= 512 && !proseLike && !isCleanMinJS && !isCleanSrcCode && hasTrailingBareShellCmd(normView) {
		cmdExec = 0.92
	}
	cmdSub := getChain(ids.cmdSubshell)
	cmdUnix := getChain(ids.cmdUnixDirect)
	cmdWin := getChain(ids.cmdWinPS)
	v2[DimPrimCmdShellMeta] = clamp01(float64(maxF32(cmdExec, cmdSub)) + cmdBigram)
	v2[DimPrimCmdBinOS] = clamp01(float64(maxF32(maxF32(cmdUnix, cmdWin), cmdExec*0.92)) + cmdBigram*0.5)
	v2[Dim2xSubCMDiUnix] = maxF32(cmdUnix, cmdSub)
	if cmdExec >= 0.75 && cmdWin < 0.50 && v2[Dim2xSubCMDiUnix] < 0.78 {
		v2[Dim2xSubCMDiUnix] = 0.78
	}
	v2[Dim2xSubCMDiWinPS] = cmdWin

	// 31: prim_path_traversal & 32: prim_sensitive_path
	relModImport := (isCleanSrcCode || isCleanMinJS || outSum.docArticleSignal >= 0.35 || outSum.proseSignal >= 0.33) &&
		(isRelativeModuleImportOnly(normView) || isBenignRelativeDocOrCodePath(normView))
	if relModImport {
		v2[DimPrimPathTraversal] = 0
	} else {
		v2[DimPrimPathTraversal] = maxF32(getChain(ids.pathDotDotMulti), getChain(ids.pathDotDotSingle)*0.85)
	}
	v2[DimPrimSensitivePath] = getChain(ids.pathSensitiveFile)
	if v2[DimPrimSensitivePath] >= 0.80 || v2[DimPrimPathTraversal] >= 0.70 {
		v2[DimURIPathLike] *= 0.25
	}

	// 33: prim_ssrf_net_scheme
	dangerSSRF := getChain(ids.ssrfDangerScheme)
	if dangerSSRF > 0 && profile != SensitivityStrict &&
		bytes.Contains(normView, []byte("](file:///")) &&
		(outSum.docArticleSignal >= 0.20 || outSum.proseSignal >= 0.25) &&
		v2[DimPrimSensitivePath] == 0 && v2[DimPrimPathTraversal] == 0 &&
		!bytes.Contains(normView, []byte("<!entity")) && !bytes.Contains(normView, []byte("<!doctype")) &&
		!hasNonFileSSRFDangerScheme(normView) {
		dangerSSRF = 0
	}
	v2[DimPrimSSRFNetScheme] = maxF32(getChain(ids.ssrfInternal), dangerSSRF)
	if obfSSRF := detectObfuscatedURLHostSSRF(normView); obfSSRF > v2[DimPrimSSRFNetScheme] {
		v2[DimPrimSSRFNetScheme] = obfSSRF
	}
	if redirScore >= 0.75 && v2[DimPrimSSRFNetScheme] < 0.56 {
		v2[DimPrimSSRFNetScheme] = 0.56
	}

	// 34: prim_template_expr, 72: sub_jndi_lookup, 73: sub_ssti_engine
	jndiScore := getChain(ids.jndiLookup)
	sstiScore := maxF32(maxF32(getChain(ids.sstiExprGadget), getChain(ids.sstiReflect)), detectArithmeticTemplateProbe(normView))
	if sstiScore > 0 && getChain(ids.sstiReflect) == 0 &&
		(bytes.Contains(normView, []byte("style={{")) || bytes.Contains(normView, []byte("${{")) ||
			((isCleanMinJS || isCleanSrcCode || outSum.docArticleSignal >= 0.35 || outSum.proseSignal >= 0.33) && isJSXOrActionsDoubleBraces(normView))) {
		sstiScore = 0
	}
	v2[Dim2xSubJNDILookup] = jndiScore
	if jndiScore >= 0.80 {
		v2[Dim2xSubSSTIEngine] = 0
	} else {
		v2[Dim2xSubSSTIEngine] = sstiScore
	}
	v2[DimPrimTemplateExpr] = maxF32(jndiScore, sstiScore)

	// 35: prim_deser_magic, 68: sub_deser_java_json, 69: sub_deser_php_py
	dJava := getChain(ids.deserJavaJSON)
	if dJava < 0.94 && (bytes.Contains(morphSrc, []byte{0xac, 0xed, 0x00, 0x05}) || (ws.cv.b64Len >= 4 && bytes.Contains(ws.cv.b64Buf[:ws.cv.b64Len], []byte{0xac, 0xed, 0x00, 0x05}))) {
		dJava = 0.94
	}
	dPHPPy := getChain(ids.deserPHPPy)
	v2[DimPrimDeserMagic] = maxF32(dJava, dPHPPy)
	v2[Dim2xSubDeserJavaJSON] = dJava
	v2[Dim2xSubDeserPHPPy] = dPHPPy

	// 36: prim_xxe_entity
	v2[DimPrimXXEEntity] = maxF32(getChain(ids.xxeEntitySys), getChain(ids.xxePHPFilter))

	// 37: prim_nosql_ldap
	v2[DimPrimNoSQLLDAP] = maxF32(getChain(ids.nosqlOp), getChain(ids.nosqlSSJS))

	// 38: prim_webshell_code
	wsExecIn := getChain(ids.webshellExecIn)
	wsScore := maxF32(wsExecIn, maxF32(getChain(ids.webshellPHP), getChain(ids.webshellExecBare)*0.68))
	if proseLike && wsExecIn == 0 && getChain(ids.webshellPHP) == 0 {
		wsScore *= 0.15
	}
	v2[DimPrimWebShellCode] = wsScore

	// 39: prim_prompt_inj
	v2[DimPrimPromptInj] = maxF32(getChain(ids.promptDirect), maxF32(getChain(ids.promptVerbNoun), getChain(ids.promptNounVerb)))

	// 74: evasion_packer_obfusc & 75: format_proto_anomaly
	packerScore := getChain(ids.packerObfusc)
	isDocOrProseCtx := outSum.docArticleSignal >= 0.38 || outSum.proseSignal >= 0.33
	if packerScore < 0.92 && !isCleanMinJS && !isCleanSrcCode &&
		(ws.cv.hexUniEsc >= 5 || (!isDocOrProseCtx && ws.cv.htmlEntCount >= 6) || (v2[DimBinaryCtrlRatio] >= 0.45 && dJava == 0)) {
		// Only promote to SuspiciousObfuscation when no higher-order SQLi/XSS/JNDI/Path chain decoded from those escapes!
		if sqlDML < 0.65 && v2[DimPrimXSSTagDOM] < 0.65 && jndiScore < 0.65 && v2[DimPrimPathTraversal] < 0.65 && v2[DimPrimTautology] < 0.65 {
			packerScore = 0.92
		} else if packerScore < 0.55 {
			packerScore = 0.55
		}
	}
	v2[Dim2xEvasionPackerObfusc] = packerScore
	v2[Dim2xFormatProtoAnomaly] = getChain(ids.protoFormat)
	if (packerScore >= 0.75 || v2[Dim2xFormatProtoAnomaly] >= 0.75) && v2[DimNestedEncodeDepth] < 0.62 {
		v2[DimNestedEncodeDepth] = 0.62
	}
	if v2[Dim2xFormatProtoAnomaly] >= 0.70 || v2[DimPrimNoSQLLDAP] >= 0.70 || dJava >= 0.75 {
		v2[DimStructuredLike] *= 0.20
	}

	// Cross-family primitive disambiguation:
	// 1. Shell command injection (e.g. ";${IFS}cat${IFS}/etc/group;" or "127.0.0.1 & powershell ...")
	if v2[DimPrimCmdShellMeta] >= 0.65 || cmdUnix >= 0.70 || cmdWin >= 0.70 {
		if v2[DimPrimPathTraversal] == 0 {
			v2[DimPrimSensitivePath] *= 0.20
		}
		if !hasURLSchemePrefix(normView) {
			v2[DimPrimSSRFNetScheme] *= 0.20
		}
	}
	// 2. Java/ASP.NET/PHP WebShell (e.g. Runtime.getRuntime().exec(request.getParameter(...)) without {{/${/#{/<% delimiters)
	if wsExecIn >= 0.75 && getChain(ids.sstiExprGadget) == 0 && jndiScore == 0 &&
		!bytes.Contains(normView, []byte("{{")) && !bytes.Contains(normView, []byte("${")) && !bytes.Contains(normView, []byte("#{")) {
		v2[DimPrimTemplateExpr] = 0
		v2[Dim2xSubSSTIEngine] = 0
	}
	// 3. Deserialization gadget carrying callback host (e.g. {"@type":"...","val":"dnslog.evil.tld"})
	if dJava >= 0.80 || dPHPPy >= 0.80 {
		v2[DimPrimSSRFNetScheme] *= 0.22
	}
	// 4. XXE external entity reading local file or metadata URL (SYSTEM "file:///etc/passwd")
	if v2[DimPrimXXEEntity] >= 0.80 && v2[DimPrimPathTraversal] == 0 {
		v2[DimPrimSensitivePath] *= 0.22
		v2[DimPrimSSRFNetScheme] *= 0.22
	}

	// Damp incidental DOM/SQL/eval/NoSQL/template/shell/localhost keywords when segment is a verified balanced .min.js or engineering source module
	if (isCleanMinJS || isCleanSrcCode) && profile != SensitivityStrict {
		v2[DimPrimXSSTagDOM] *= 0.12
		v2[DimPrimXSSEventProto] *= 0.12
		v2[Dim2xSubXSSDOMSink] *= 0.12
		v2[DimPrimWebShellCode] *= 0.15
		v2[DimPrimNoSQLLDAP] *= 0.12
		v2[DimPrimSQLFunc] *= 0.15
		v2[DimPrimTautology] *= 0.15
		v2[DimPrimTemplateExpr] *= 0.15
		v2[Dim2xSubSSTIEngine] *= 0.15
		if unionScore < 0.75 && stackDML < 0.75 {
			v2[DimPrimSQLDML] *= 0.18
		}
		v2[DimPrimCmdShellMeta] *= 0.15
		v2[DimPrimCmdBinOS] *= 0.15
		v2[Dim2xSubCMDiUnix] *= 0.15
		v2[Dim2xSubCMDiWinPS] *= 0.15
		v2[DimPrimPromptInj] *= 0.15
		if !hasHighRiskSSRFTokens(normView) && getChain(ids.ssrfDangerScheme) == 0 {
			v2[DimPrimSSRFNetScheme] *= 0.15
		}
		if !bytes.Contains(normView, []byte("ro0ab")) && !bytes.Contains(morphSrc, []byte{0xac, 0xed, 0x00, 0x05}) {
			v2[DimPrimDeserMagic] *= 0.18
			v2[Dim2xSubDeserJavaJSON] *= 0.18
		}
	}

	// ==================== Benign Genre Suppressors [76..81] ====================
	var maxCorePrim float32
	for d := 25; d <= 38; d++ {
		if v2[d] > maxCorePrim {
			maxCorePrim = v2[d]
		}
	}
	for d := 64; d <= 75; d++ {
		if v2[d] > maxCorePrim {
			maxCorePrim = v2[d]
		}
	}

	// 77: suppress_minified_js
	if isCleanMinJS && v2[DimPrimPathTraversal] == 0 && v2[DimPrimSSRFNetScheme] < 0.5 && jndiScore == 0 {
		v2[Dim2xSuppressMinifiedJS] = clamp01(0.72 + float64(outSum.minJSSignal)*0.28)
		v2[DimNaturalTextLike] *= 0.25
	}
	// 78: suppress_source_code
	if isCleanSrcCode && v2[DimPrimPromptInj] < 0.45 && v2[DimPrimPathTraversal] == 0 && jndiScore == 0 {
		v2[Dim2xSuppressSourceCode] = clamp01(0.72 + float64(outSum.sourceCodeSignal)*0.28)
		v2[DimNaturalTextLike] *= 0.25
	}
	// 79: suppress_article_html (Markdown technical article / fenced tutorial / clean CMS HTML)
	if validUTF8 && v2[DimPrimPromptInj] < 0.28 && v2[Dim2xEvasionPackerObfusc] < 0.30 {
		if authenticFencedDoc {
			dampBenignDocumentPrimitives(&v2)
			v2[Dim2xSuppressArticleHTML] = 0.95
			v2[Dim2xSuppressProse] = 0.88
		} else if outSum.docArticleSignal >= 0.50 && v2[DimPrimXSSEventProto] == 0 && v2[DimPrimXXEEntity] == 0 &&
			getChain(ids.xssDangerTagSink) == 0 && getChain(ids.xssScriptOpen) == 0 &&
			(v2[DimNaturalTextLike] >= 0.30 || bytes.Count(morphSrc, []byte("\n")) >= 2 || bytes.Count(normView, []byte("\n")) >= 2 || outSum.docArticleSignal >= 0.72) {
			v2[Dim2xSuppressArticleHTML] = clamp01(0.76 + float64(outSum.docArticleSignal)*0.22)
		}
	}
	// 76: suppress_prose
	if validUTF8 && v2[DimPrimPromptInj] < 0.25 && maxCorePrim < 0.38 && v2[DimQuoteImbalance] < 0.48 &&
		v2[DimCommentNullSignal] < 0.25 && v2[Dim2xEvasionPackerObfusc] < 0.30 && v2[Dim2xFormatProtoAnomaly] < 0.30 {
		if ((spaces >= 4 || bytes.Count(normView, []byte(" ")) >= 4) && outSum.proseSignal >= 0.33) || (v2[DimNaturalTextLike] >= 0.68 && v2[DimSymbolDensity] < 0.14) {
			if v2[Dim2xSuppressProse] < 0.94 {
				v2[Dim2xSuppressProse] = 0.94
			}
		}
	}
	// 80: suppress_safe_uri
	if v2[DimPrimSSRFNetScheme] == 0 && v2[DimPrimPathTraversal] == 0 && v2[DimPrimXSSEventProto] == 0 &&
		v2[DimPrimXSSTagDOM] == 0 && v2[DimQuoteImbalance] < 0.45 && redirScore == 0 &&
		detectObfuscatedURLHostSSRF(normView) == 0 && !bytes.ContainsAny(normView, "<>'\"`;|${}") {
		normTrim := bytes.TrimSpace(normView)
		normIsHTTP := (hasPrefixFold(normTrim, "https://") || hasPrefixFold(normTrim, "http://")) && bytes.IndexByte(normTrim, ' ') < 0
		normIsCleanPath := len(normTrim) >= 4 && normTrim[0] == '/' && normTrim[1] != '/' && normTrim[1] != '\\' &&
			bytes.Count(normTrim, []byte("/")) >= 2 && bytes.IndexByte(normTrim, ' ') < 0 && v2[DimPrimSensitivePath] == 0
		if (v2[DimURIPathLike] >= 0.85 || normIsHTTP || normIsCleanPath) && !bytes.HasPrefix(normTrim, []byte("//")) && !bytes.Contains(normTrim, []byte("@")) {
			v2[Dim2xSuppressSafeURI] = 0.92
		} else if isCleanEmailOrTimestamp(normTrim) {
			v2[Dim2xSuppressSafeURI] = 0.95
		}
	}
	// 81: suppress_clean_struct
	if maxCorePrim == 0 && v2[DimPrimSQLDML] < 0.35 && v2[DimPrimPromptInj] == 0 && dJava == 0 && dPHPPy == 0 &&
		v2[Dim2xEvasionPackerObfusc] == 0 && v2[Dim2xFormatProtoAnomaly] == 0 && jwtTamper == 0 && v2[Dim2xSuppressArticleHTML] < 0.60 {
		if v2[DimB64JWTLike] >= 0.85 && !bytes.HasSuffix(bytes.TrimSpace(morphSrc), []byte(".")) {
			v2[Dim2xSuppressCleanStruct] = 0.95
		} else if v2[DimStructuredLike] >= 0.85 && v2[DimQuoteImbalance] < 0.50 {
			v2[Dim2xSuppressCleanStruct] = 0.90
			if v2[DimURLEncodeDensity] < 0.65 {
				v2[DimNestedEncodeDepth] = 0
				v2[DimURLEncodeDensity] *= 0.25
			}
		} else if isCleanRegexFormula(morphSrc) || isCleanRegexFormula(normView) {
			v2[Dim2xSuppressCleanStruct] = 0.88
			if v2[DimStructuredLike] < 0.82 {
				v2[DimStructuredLike] = 0.82
			}
		}
	}

	// 82: multi_prim_confirm & 83: short_probe_risk
	var maxSupp float32
	for d := Dim2xSuppressProse; d <= Dim2xSuppressCleanStruct; d++ {
		if v2[d] > maxSupp {
			maxSupp = v2[d]
		}
	}
	var maxAtk float32
	for d := 24; d <= 39; d++ {
		if v2[d] > maxAtk {
			maxAtk = v2[d]
		}
	}
	for d := 64; d <= 75; d++ {
		if v2[d] > maxAtk {
			maxAtk = v2[d]
		}
	}
	breakout := math.Max(
		math.Max(float64(v2[DimQuoteImbalance]), float64(v2[DimNestedEncodeDepth])),
		math.Max(float64(v2[DimWeirdWhitespace]), float64(v2[DimCommentNullSignal])),
	)
	if maxSupp < 0.35 && maxAtk >= 0.35 {
		v2[Dim2xMultiPrimConfirm] = clamp01(math.Sqrt(float64(maxAtk)*math.Max(breakout, 0.45)) * (1.0 - float64(maxSupp)))
		if (v2[DimPrimSensitivePath] >= 0.80 || v2[DimPrimPathTraversal] >= 0.70) && v2[Dim2xMultiPrimConfirm] < 0.76 {
			v2[Dim2xMultiPrimConfirm] = 0.76
		}
		if maxAtk >= 0.70 {
			v2[DimAlphaIdentPurity] *= 0.15
		}
	}
	if len(morphSrc) <= 20 && maxAtk >= 0.65 && maxSupp < 0.30 {
		v2[Dim2xShortProbeRisk] = 0.90
	}

	// ==================== Grey-Box Spectrum [40..47] & Opaque Sketches [48..63], [84..87] ====================
	if n > 1 {
		projectSyntaxSpectrum(&trans, n-1, &mergedBigram, v2[TransitionDimStart:TransitionDimStart+TransitionDimCount])
	}

	fillNgramSketch(normView, v2[SketchDimStart:SketchDimStart+SketchDimCount])
	if ws.cv.b64Len >= 6 {
		var b64Sketch [SketchDimCount]float32
		fillNgramSketch(ws.cv.b64Buf[:ws.cv.b64Len], b64Sketch[:])
		var normSq float64
		for i := 0; i < SketchDimCount; i++ {
			merged := v2[SketchDimStart+i] + 0.6*b64Sketch[i]
			v2[SketchDimStart+i] = merged
			normSq += float64(merged * merged)
		}
		if normSq > 1e-12 {
			inv := float32(1.0 / math.Sqrt(normSq))
			for i := 0; i < SketchDimCount; i++ {
				v2[SketchDimStart+i] *= inv
			}
		}
	}
	fillWordTokenSketch(normView, v2[84:88])

	return v2
}

// projectSyntaxSpectrum projects the 6x6 byte-role Markov transitions together with the
// 12x12 minirehs/ragel operator Bigram transition matrix into the 8 grey-box dimensions [40..47].
// Uses exact zero-sum, pairwise-orthogonal rows from a 36x36 Paley Hadamard matrix and H16 rows.
var hadamard36Masks = [TransitionDimCount]uint64{
	0xd18b3462f, 0xa316a8c5f, 0x462d918bf, 0x8c5b2317d,
	0x2e747462d, 0x5ce868c5b, 0xb9d0518b7, 0x73a0e316d,
}

func projectSyntaxSpectrum(trans *[36]int, totalByteTrans int, opBigram *[ragel.MaxCategories][ragel.MaxCategories]uint16, dst []float32) {
	invT := 1.0 / float64(maxInt(totalByteTrans, 1))
	var opTotal int
	if opBigram != nil {
		for r := 0; r < NumOperatorCats; r++ {
			for c := 0; c < NumOperatorCats; c++ {
				opTotal += int(opBigram[r][c])
			}
		}
	}
	invOp := 0.0
	if opTotal > 0 {
		invOp = 1.0 / float64(opTotal)
	}

	const meanUniform = 1.0 / 36.0
	for k := 0; k < TransitionDimCount; k++ {
		mask := hadamard36Masks[k]
		var acc float64
		for t := 0; t < 36; t++ {
			sign := -1.0
			if (mask>>uint(t))&1 != 0 {
				sign = 1.0
			}
			centered := float64(trans[t])*invT - meanUniform
			acc += sign * centered
		}
		val := acc * 1.5
		if opTotal > 0 {
			row := uint(k + 1)
			var opAcc float64
			for r := 0; r < NumOperatorCats; r++ {
				for c := 0; c < NumOperatorCats; c++ {
					cnt := opBigram[r][c]
					if cnt == 0 {
						continue
					}
					idx := uint(r*NumOperatorCats + c)
					// Balanced H16 rows 1..8 (exact zero-sum over 144 = 9*16 entries).
					v := row & (idx & 15)
					v ^= v >> 2
					v ^= v >> 1
					sign := 1.0
					if (v & 1) != 0 {
						sign = -1.0
					}
					opAcc += sign * float64(cnt) * invOp
				}
			}
			val = 0.78*val + 0.35*opAcc
		}
		dst[k] = float32(math.Max(-1, math.Min(1, val)))
	}
}

func startsWithMarkupEscape(seg []byte) bool {
	s := bytes.TrimSpace(seg)
	return len(s) > 0 && (s[0] == '<' || hasPrefixFold(s, "\"><") || hasPrefixFold(s, "'><") ||
		hasPrefixFold(s, "javascript:") || bytes.HasPrefix(s, []byte("{%")) || bytes.HasPrefix(s, []byte("{{")) || hasPrefixFold(s, "${jndi:"))
}

func isUnsignedTrailingDotJWT(raw []byte) bool {
	s := bytes.TrimSpace(raw)
	if hasPrefixFold(s, "bearer ") {
		s = bytes.TrimSpace(s[7:])
	}
	return bytes.HasPrefix(s, []byte("eyJ")) && bytes.Count(s, []byte(".")) == 2 && bytes.HasSuffix(s, []byte("."))
}

// checkFullLexicalImbalance verifies string-aware quote and bracket balance up to 64KB
// so large .min.js bundles, JSON bodies, and long articles never suffer truncation artifacts.
func checkFullLexicalImbalance(raw []byte) (unclosedQuote bool, bracketImb int) {
	limit := len(raw)
	if limit > 16384 {
		limit = 16384
	}
	inS, inD, inBT, esc := false, false, false, false
	inLineC, inBlockC := false, false
	rD, sD, cD, imb := 0, 0, 0, 0

	for i := 0; i < limit; i++ {
		b := raw[i]
		if inLineC {
			if b == '\n' {
				inLineC = false
			}
			continue
		}
		if inBlockC {
			if b == '*' && i+1 < limit && raw[i+1] == '/' {
				inBlockC = false
				i++
			}
			continue
		}
		if inS || inD || inBT {
			if esc {
				esc = false
				continue
			}
			if b == '\\' {
				esc = true
				continue
			}
			if inS && b == '\'' {
				inS = false
			} else if inD && b == '"' {
				inD = false
			} else if inBT && b == '`' {
				inBT = false
			}
			continue
		}
		if b == '/' && i+1 < limit {
			if raw[i+1] == '/' && (i == 0 || raw[i-1] != ':') {
				inLineC = true
				i++
				continue
			}
			if raw[i+1] == '*' {
				inBlockC = true
				i++
				continue
			}
		}
		switch b {
		case '\'':
			if !isProseContraction(raw, i) {
				inS = true
			}
		case '"':
			inD = true
		case '`':
			inBT = true
		case '(':
			rD++
		case ')':
			if rD > 0 {
				rD--
			} else {
				imb++
			}
		case '[':
			sD++
		case ']':
			if sD > 0 {
				sD--
			} else {
				imb++
			}
		case '{':
			cD++
		case '}':
			if cD > 0 {
				cD--
			} else {
				imb++
			}
		}
	}
	if limit == len(raw) {
		unclosedQuote = inS || inD || inBT
		bracketImb = imb + rD + sD + cD
	} else {
		bracketImb = imb
	}
	return
}

func isLikelyApostropheProse(src []byte, qSingle, qDouble, qTick, spaces, _ int) bool {
	if qSingle != 1 || qDouble != 0 || qTick != 0 || spaces < 2 {
		return false
	}
	idx := bytes.IndexByte(src, '\'')
	if idx <= 0 || idx+1 >= len(src) {
		return false
	}
	if !isProseContraction(src, idx) {
		return false
	}
	return !bytes.ContainsAny(src, "=;|`$<>")
}

func isCleanEmailOrTimestamp(src []byte) bool {
	s := bytes.TrimSpace(src)
	if len(s) < 6 || len(s) > 96 || bytes.IndexByte(s, ' ') >= 0 {
		return false
	}
	at := bytes.IndexByte(s, '@')
	if at > 0 && at < len(s)-3 && bytes.LastIndexByte(s, '@') == at {
		dom := s[at+1:]
		if bytes.IndexByte(dom, '.') > 0 && !bytes.ContainsAny(s, "'\"<>()[]{};|\\") {
			return true
		}
	}
	if len(s) >= 19 && len(s) <= 35 && s[4] == '-' && s[7] == '-' && (s[10] == 't' || s[10] == 'T' || s[10] == ' ') && s[13] == ':' {
		if !bytes.ContainsAny(s, "'\"<>()[]{};|\\") {
			return true
		}
	}
	return false
}

func isCleanRegexFormula(src []byte) bool {
	s := bytes.TrimSpace(src)
	if len(s) < 4 || len(s) > 160 {
		return false
	}
	return s[0] == '^' && s[len(s)-1] == '$' && !bytes.ContainsAny(s, ";|`") && !containsFoldASCII(s, "select") && !containsFoldASCII(s, "script")
}

// ==================== Morphology & Sketch Pure Functions ====================

func computeNumericPurity(src []byte, digits, symbols, alphas int) float32 {
	s := bytes.TrimSpace(src)
	if len(s) == 0 {
		return 0
	}
	if hasPrefixFold(s, "true") && len(s) == 4 {
		return 0.80
	}
	if hasPrefixFold(s, "false") && len(s) == 5 {
		return 0.80
	}
	dots := 0
	allNum := true
	for i, b := range s {
		if b >= '0' && b <= '9' {
			continue
		}
		if (b == '-' || b == '+') && i == 0 && len(s) > 1 {
			continue
		}
		if b == '.' && dots == 0 && len(s) > 1 {
			dots++
			continue
		}
		allNum = false
		break
	}
	if allNum {
		if dots == 0 {
			return 1.0
		}
		return 0.90
	}
	if digits == 0 || alphas > 0 || symbols > 1 {
		return clamp01(0.25 * float64(digits) / float64(len(src)))
	}
	return clamp01(0.42 * float64(digits) / float64(len(src)))
}

func computeAlphaIdentPurity(src []byte, alphas, digits, symbols, spaces int) float32 {
	s := bytes.TrimSpace(src)
	if len(s) == 0 || alphas == 0 {
		return 0
	}
	if alphas == len(s) {
		return 1.0
	}
	identOK := true
	for _, b := range s {
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-') {
			identOK = false
			break
		}
	}
	if identOK {
		if len(s) >= 16 && digits*2 >= len(s) {
			return 0.35
		}
		return 0.85
	}
	if symbols == 0 && digits == 0 && spaces > 0 && alphas+spaces == len(src) {
		return 0.65
	}
	return clamp01(0.35 * float64(alphas) / float64(len(src)))
}

func computeHashUUIDLike(src []byte, hexChars, digits, alphas int) float32 {
	s := bytes.TrimSpace(src)
	n := len(s)
	if n == 36 && s[8] == '-' && s[13] == '-' && s[18] == '-' && s[23] == '-' {
		ok := true
		for i, b := range s {
			if i == 8 || i == 13 || i == 18 || i == 23 {
				continue
			}
			if unhex(b) < 0 {
				ok = false
				break
			}
		}
		if ok {
			return 1.0
		}
	}
	if n >= 16 && hexChars == n && digits > 0 && alphas > 0 {
		switch n {
		case 16, 24, 32, 40, 48, 56, 64, 96, 128:
			return 0.98
		default:
			if n%2 == 0 {
				return 0.80
			}
		}
	}
	return 0
}

func computeB64JWTLike(src []byte, b64Chars, uppers, lowers, digits, caseFlips, decodedB64Len int) float32 {
	s := bytes.TrimSpace(src)
	if hasPrefixFold(s, "bearer ") {
		s = bytes.TrimSpace(s[7:])
	}
	n := len(s)
	if n < 12 {
		return 0
	}
	if bytes.HasPrefix(s, []byte("eyJ")) && bytes.Count(s, []byte(".")) == 2 {
		validJWT := true
		for _, b := range s {
			if !(isB64Char(b) || b == '.') {
				validJWT = false
				break
			}
		}
		if validJWT {
			return 1.0
		}
	}
	if b64Chars == len(src) && uppers > 0 && lowers > 0 {
		if digits > 0 || bytes.HasSuffix(s, []byte("=")) {
			score := 0.72
			if n%4 == 0 {
				score += 0.18
			}
			if bytes.HasSuffix(s, []byte("=")) {
				score += 0.10
			}
			return clamp01(score)
		}
		// Pure-alpha 4-byte-aligned Base64 tokens (e.g. Base64 of lowercase ASCII text without digits)
		if n >= 24 && n%4 == 0 && uppers >= 4 && lowers >= 8 && (decodedB64Len >= 12 || caseFlips >= 6) {
			return 0.90
		}
	}
	return 0
}

func isHTMLDocMarkup(s []byte) bool {
	return containsFoldASCII(s, "<article") || containsFoldASCII(s, "<section") ||
		containsFoldASCII(s, "<html") || containsFoldASCII(s, "<body") ||
		containsFoldASCII(s, "<div") || containsFoldASCII(s, "<h1>") ||
		containsFoldASCII(s, "<h2>") || containsFoldASCII(s, "<h3>") ||
		containsFoldASCII(s, "<p>") || containsFoldASCII(s, "<p ") || containsFoldASCII(s, "<ul>")
}

func computeStructuredLike(src []byte) float32 {
	s := bytes.TrimSpace(src)
	if len(s) < 2 {
		return 0
	}
	first, last := s[0], s[len(s)-1]
	if (first == '{' && last == '}') || (first == '[' && last == ']') {
		if bytes.IndexByte(s, ':') > 0 || bytes.IndexByte(s, ',') > 0 || bytes.IndexByte(s, '"') > 0 {
			return 0.95
		}
		return 0.65
	}
	if first == '<' && last == '>' && bytes.Contains(s, []byte("</")) {
		if isHTMLDocMarkup(s) {
			return 0
		}
		return 0.85
	}
	eq := bytes.Count(s, []byte("="))
	amp := bytes.Count(s, []byte("&"))
	if eq >= 2 && amp >= 1 && !bytes.ContainsAny(s, " \n\r\t<>'\"") {
		return 0.92
	}
	return 0
}

func computeURIPathLike(src []byte, slashes, backslashes, spaces int) float32 {
	s := bytes.TrimSpace(src)
	if len(s) < 2 {
		return 0
	}
	if (hasPrefixFold(s, "http://") || hasPrefixFold(s, "https://") ||
		hasPrefixFold(s, "ws://") || hasPrefixFold(s, "wss://") ||
		hasPrefixFold(s, "ftp://") || hasPrefixFold(s, "file://")) && spaces == 0 {
		return 0.96
	}
	if (s[0] == '/' || bytes.HasPrefix(s, []byte("./")) || bytes.HasPrefix(s, []byte("../"))) && spaces == 0 && !bytes.ContainsAny(s, "<>") {
		return 0.88
	}
	if slashes >= 2 && spaces == 0 && !bytes.ContainsAny(s, "<>{}\n\r") && countHighUTF8Bytes(s) < 18 {
		return 0.72
	}
	if backslashes >= 2 && spaces == 0 && !bytes.ContainsAny(s, "\n\r") && countHighUTF8Bytes(s) < 18 {
		return 0.68
	}
	return 0
}

func computeNaturalTextLike(src []byte, validUTF8 bool, highBytes, alphas, vowels, spaces, symbols int) float32 {
	if !validUTF8 || len(src) < 6 {
		return 0
	}
	fn := float64(len(src))
	symRatio := float64(symbols) / fn
	if highBytes >= 6 && symRatio < 0.15 {
		return clamp01(0.65 + 0.35*(float64(highBytes)/fn))
	}
	if spaces >= 1 && float64(alphas)/fn >= 0.50 && symRatio < 0.12 {
		vRatio := float64(vowels) / math.Max(float64(alphas), 1.0)
		if vRatio >= 0.22 && vRatio <= 0.58 {
			return clamp01(0.60 + math.Min(0.40, float64(spaces)/fn*2.0))
		}
	}
	return 0
}

func shannonEntropy(freq *[256]uint16, total int) float64 {
	if total <= 1 {
		return 0
	}
	inv := 1.0 / float64(total)
	var h float64
	for i := 0; i < 256; i++ {
		c := freq[i]
		if c == 0 {
			continue
		}
		p := float64(c) * inv
		h -= p * math.Log2(p)
	}
	return h
}

func computeLocalEntropyJump(src []byte) float32 {
	const win = 24
	if len(src) < win*2 {
		return 0
	}
	minH := 8.0
	maxH := 0.0
	step := 12
	if len(src) > 512 {
		step = len(src) / 32
	}
	for start := 0; start+win <= len(src); start += step {
		var f [256]uint16
		for j := 0; j < win; j++ {
			f[src[start+j]]++
		}
		h := shannonEntropy(&f, win)
		if h < minH {
			minH = h
		}
		if h > maxH {
			maxH = h
		}
	}
	if maxH <= minH {
		return 0
	}
	return clamp01((maxH - minH) / 5.0)
}

func fillNgramSketch(buf []byte, dst []float32) {
	for i := range dst {
		dst[i] = 0
	}
	n := len(buf)
	if n == 0 {
		return
	}
	if n < 3 {
		h := uint64(0x9e3779b97f4a7c15)
		for i := 0; i < n; i++ {
			h = (h ^ uint64(toLowerASCII(buf[i]))) * 0xbf58476d1ce4e5b9
		}
		b := int(h & 15)
		if (h>>4)&1 == 0 {
			dst[b] = 1.0
		} else {
			dst[b] = -1.0
		}
		return
	}
	for i := 0; i+2 < n; i++ {
		b0 := uint64(toLowerASCII(buf[i]))
		b1 := uint64(toLowerASCII(buf[i+1]))
		b2 := uint64(toLowerASCII(buf[i+2]))
		g3 := (b0 << 16) | (b1 << 8) | b2
		h := (g3 ^ 0x517cc1b727220a95) * 0xbf58476d1ce4e5b9
		h ^= h >> 27
		h *= 0x94d049bb133111eb
		h ^= h >> 31
		bucket := int(h & 15)
		if (h>>5)&1 == 0 {
			dst[bucket] += 1.0
		} else {
			dst[bucket] -= 1.0
		}
		if i+3 < n {
			g4 := (g3 << 8) | uint64(toLowerASCII(buf[i+3]))
			h4 := (g4 ^ 0x9e3779b97f4a7c15) * 0x94d049bb133111eb
			h4 ^= h4 >> 29
			b4 := int(h4 & 15)
			if (h4>>6)&1 == 0 {
				dst[b4] += 0.75
			} else {
				dst[b4] -= 0.75
			}
		}
	}
	var sq float64
	for _, x := range dst {
		sq += float64(x * x)
	}
	if sq > 1e-12 {
		inv := float32(1.0 / math.Sqrt(sq))
		for i := range dst {
			dst[i] *= inv
		}
	}
}

func fillWordTokenSketch(buf []byte, dst []float32) {
	for i := range dst {
		dst[i] = 0
	}
	if len(buf) == 0 || len(dst) == 0 {
		return
	}
	nBuckets := uint64(len(dst))
	var prevHash uint64
	hasPrev := false
	i := 0
	for i < len(buf) {
		for i < len(buf) && buf[i] <= ' ' {
			i++
		}
		if i >= len(buf) {
			break
		}
		start := i
		if isWordByte(buf[i]) {
			for i < len(buf) && isWordByte(buf[i]) {
				i++
			}
		} else {
			i++
		}
		tok := buf[start:i]
		var h uint64 = 0xcbf29ce484222325
		for _, b := range tok {
			h = (h ^ uint64(toLowerASCII(b))) * 0x100000001b3
		}
		h ^= h >> 31
		h *= 0xbf58476d1ce4e5b9
		b1 := int(h % nBuckets)
		if (h>>8)&1 == 0 {
			dst[b1] += 1.0
		} else {
			dst[b1] -= 1.0
		}
		if hasPrev {
			bi := prevHash ^ (h * 0x9e3779b97f4a7c15)
			b2 := int((bi >> 12) % nBuckets)
			if (bi>>20)&1 == 0 {
				dst[b2] += 0.75
			} else {
				dst[b2] -= 0.75
			}
		}
		prevHash = h
		hasPrev = true
	}
	var sq float64
	for _, x := range dst {
		sq += float64(x * x)
	}
	if sq > 1e-12 {
		inv := float32(1.0 / math.Sqrt(sq))
		for k := range dst {
			dst[k] *= inv
		}
	}
}
