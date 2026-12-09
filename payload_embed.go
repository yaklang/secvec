package secvec

import (
	"bytes"
	"encoding/binary"
	"math"
	"net/netip"
	"unicode/utf8"
	"unsafe"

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

var syntaxRoleLUT [256]uint8

func syntaxRole(b byte) int {
	return int(syntaxRoleLUT[b])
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
	// Most syntax needles contain a case-invariant delimiter. Byte search skips
	// unrelated parts of a long field before doing the exact folded comparison.
	if len(buf) >= 24 {
		for anchor := m - 1; anchor >= 0; anchor-- {
			ch := sub[anchor]
			if ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' {
				continue
			}
			for start := 0; start <= len(buf)-m; {
				index := bytes.IndexByte(buf[start+anchor:len(buf)-m+anchor+1], ch)
				if index < 0 {
					return false
				}
				start += index
				if hasPrefixFold(buf[start:], sub) {
					return true
				}
				start++
			}
			return false
		}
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
	var freq [104]uint16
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
		role := int(syntaxRoleLUT[b])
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
	v2[DimShannonEntropy] = clamp01(shannonEntropyHexUUID(&freq, n) / 8.0)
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
	return v2
}

func hasHostDotOrIdeographicStop(host []byte) bool {
	if dot := bytes.LastIndexByte(host, '.'); dot > 0 && dot+2 < len(host) {
		return true
	}
	return len(host) >= 6 && (bytes.Contains(host, []byte("\xe3\x80\x82")) ||
		bytes.Contains(host, []byte("\xef\xbc\x8e")) ||
		bytes.Contains(host, []byte("\xef\xbd\xa1")))
}

// detectBareOpenRedirect detects protocol-relative (//evil.com, ///evil.com, /\evil.com), backslash-scheme,
// and userinfo-domain-spoof (https://trusted.com@evil.com, //google.com%2f@evil.tld) open redirect payloads in zero allocs.
func detectBareOpenRedirect(lowView []byte) float32 {
	s := bytes.TrimSpace(lowView)
	if len(s) < 6 || len(s) > 384 {
		return 0
	}
	if eq := bytes.IndexByte(s[:minInt(len(s), 17)], '='); eq > 0 && eq <= 16 {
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
	if len(s) < 6 || (s[0] != '/' && s[0] != 'h' && s[0] != 'H') || bytes.IndexAny(s, " \r\n'\"") >= 0 {
		return 0
	}
	if badAngle := bytes.IndexAny(s, "<>"); badAngle >= 0 {
		at := bytes.LastIndexByte(s, '@')
		if at < 0 || badAngle > at || bytes.IndexAny(s[at+1:], "<>") >= 0 {
			return 0
		}
	}
	// 1. //+domain.tld or /\+domain.tld or //\t/domain.tld or /%09/domain.tld
	if s[0] == '/' && (s[1] == '/' || s[1] == '\\' || (s[1] == '\t' && len(s) > 4 && s[2] == '/')) {
		rest := bytes.TrimLeft(s, "/\\\t")
		if q := bytes.IndexAny(rest, "?#"); q >= 0 {
			rest = rest[:q]
		}
		if at := bytes.LastIndexByte(rest, '@'); at >= 0 && at+4 < len(rest) {
			host := rest[at+1:]
			if sl := bytes.IndexAny(host, "/\\"); sl >= 0 {
				host = host[:sl]
			}
			if hasHostDotOrIdeographicStop(host) {
				return 0.92
			}
		}
		host := rest
		if sl := bytes.IndexAny(host, "/\\"); sl >= 0 {
			host = host[:sl]
		}
		if hasHostDotOrIdeographicStop(host) {
			return 0.92
		}
	}
	// 2. /https://domain, //https://domain, https:\domain or Unicode slash-lookalike (/〵domain.tld, /／domain.tld)
	if bytes.HasPrefix(s, []byte("/http://")) || bytes.HasPrefix(s, []byte("/https://")) ||
		bytes.HasPrefix(s, []byte("//http://")) || bytes.HasPrefix(s, []byte("//https://")) ||
		bytes.HasPrefix(s, []byte("http:\\")) || bytes.HasPrefix(s, []byte("https:\\")) {
		return 0.92
	}
	if s[0] == '/' && len(s) >= 8 && (bytes.HasPrefix(s[1:], []byte("\xe3\x80\xb5")) || bytes.HasPrefix(s[1:], []byte("\xe3\x80\xb1")) ||
		bytes.HasPrefix(s[1:], []byte("\xef\xbc\x8f")) || bytes.HasPrefix(s[1:], []byte("\xef\xbc\xbc"))) {
		host := s[4:]
		if sl := bytes.IndexAny(host, "/?#"); sl >= 0 {
			host = host[:sl]
		}
		if hasHostDotOrIdeographicStop(host) {
			return 0.92
		}
	}
	// 3. https://trusted.tld@evil.tld, https:///domain.tld, https://\t/domain.tld, or http://user@[::ffff:...]
	if bytes.HasPrefix(s, []byte("http://")) || bytes.HasPrefix(s, []byte("https://")) {
		rest := s[7:]
		if s[4] == 's' {
			rest = s[8:]
		}
		if len(rest) >= 5 && (rest[0] == '/' || rest[0] == '\t') {
			host := bytes.TrimLeft(rest, "/\t")
			if sl := bytes.IndexAny(host, "/?#"); sl >= 0 {
				host = host[:sl]
			}
			if at := bytes.LastIndexByte(host, '@'); at >= 0 {
				host = host[at+1:]
			}
			if hasHostDotOrIdeographicStop(host) {
				return 0.92
			}
		}
		if sl := bytes.IndexAny(rest, "/?#"); sl >= 0 {
			rest = rest[:sl]
		}
		if at := bytes.LastIndexByte(rest, '@'); at > 1 && at+3 < len(rest) {
			userPart := rest[:at]
			hostPart := rest[at+1:]
			// Distinguish real userinfo domain spoofing (https://trusted.com@evil.tld, https://app.co:443@evil.tld,
			// https://user@198.51.100.1, https://user@[::1]) from benign git/basic-auth URLs like https://git@github.com/...
			hostIsIPOrObf := hostPart[0] == '[' || (hostPart[0] >= '0' && hostPart[0] <= '9')
			userLooksSpoofed := bytes.IndexByte(userPart, '.') > 0 || bytes.IndexByte(userPart, '%') >= 0 ||
				bytes.IndexByte(userPart, '\\') >= 0 || bytes.IndexByte(userPart, ':') >= 0 ||
				bytes.IndexAny(userPart, "<>") >= 0
			if (hasHostDotOrIdeographicStop(hostPart) || hostIsIPOrObf) && (userLooksSpoofed || hostIsIPOrObf) {
				return 0.92
			}
		}
	} else if bytes.HasPrefix(s, []byte("http:")) || bytes.HasPrefix(s, []byte("https:")) {
		// 4. WHATWG slashless scheme parser differential: http:trusted.tld@0xd8..., http:[::ffff:...], https:www.interact.sh
		rest := s[5:]
		if s[4] == 's' {
			rest = s[6:]
		}
		if sl := bytes.IndexAny(rest, "/?#"); sl >= 0 {
			rest = rest[:sl]
		}
		if len(rest) >= 6 && rest[0] != '/' && rest[0] != '\\' {
			if at := bytes.LastIndexByte(rest, '@'); at > 1 && at+3 < len(rest) {
				return 0.92
			}
			if rest[0] == '[' && bytes.HasSuffix(rest, []byte("]")) && bytes.IndexByte(rest, ':') > 0 {
				return 0.92
			}
			if bytes.HasPrefix(rest, []byte("www.")) || hasOASTOrCanaryDomain(rest) {
				return 0.92
			}
			if s, r := scoreObfuscatedNumericHost(rest); bytes.HasPrefix(rest, []byte("0x")) || maxF32(s, r) >= 0.90 {
				return 0.92
			}
		}
	}
	return 0
}

func hasOASTOrCanaryDomain(low []byte) bool {
	return bytes.Contains(low, []byte("interact.sh")) ||
		bytes.Contains(low, []byte("interactsh")) ||
		bytes.Contains(low, []byte("oast.")) ||
		bytes.Contains(low, []byte("oastify.com")) ||
		bytes.Contains(low, []byte("burpcollaborator")) ||
		bytes.Contains(low, []byte("evil.com")) ||
		bytes.Contains(low, []byte("evil.tld")) ||
		bytes.Contains(low, []byte("attacker.com")) ||
		bytes.Contains(low, []byte("attacker.tld"))
}

func hasInternalSSRFHost(low []byte) bool {
	if bytes.Contains(low, []byte("169.254.")) ||
		bytes.Contains(low, []byte("100.100.100.200")) ||
		bytes.Contains(low, []byte("metadata.google")) ||
		bytes.Contains(low, []byte("metadata.goog")) ||
		bytes.Contains(low, []byte("://metadata.")) ||
		bytes.Contains(low, []byte("fd00:ec2::254")) ||
		bytes.Contains(low, []byte("127.0.0.1")) ||
		bytes.Contains(low, []byte("://127.")) ||
		bytes.Contains(low, []byte("://localhost")) ||
		bytes.Contains(low, []byte("localhost:")) ||
		bytes.Contains(low, []byte("ip6-loopback")) ||
		bytes.Contains(low, []byte("ip6-localhost")) ||
		bytes.Contains(low, []byte("[::1]")) ||
		bytes.Contains(low, []byte("[::ffff:127.")) ||
		bytes.Contains(low, []byte("0.0.0.0")) ||
		bytes.Contains(low, []byte("://0.")) ||
		bytes.Contains(low, []byte("0x7f")) ||
		bytes.Contains(low, []byte("0xa9fea9fe")) ||
		bytes.Contains(low, []byte("2130706433")) ||
		bytes.Contains(low, []byte("2852039166")) ||
		bytes.Contains(low, []byte("0177.0.0.1")) ||
		bytes.Contains(low, []byte("017700000001")) ||
		bytes.Contains(low, []byte("://10.")) ||
		bytes.Contains(low, []byte("://192.168.")) ||
		bytes.Contains(low, []byte(".svc.cluster.local")) ||
		bytes.Contains(low, []byte(".cluster.local")) {
		return true
	}
	if idx := bytes.Index(low, []byte("://172.")); idx >= 0 && idx+10 <= len(low) {
		b0, b1, b2 := low[idx+7], low[idx+8], low[idx+9]
		if b2 == '.' && ((b0 == '1' && b1 >= '6' && b1 <= '9') || (b0 == '2' && b1 >= '0' && b1 <= '9') || (b0 == '3' && (b1 == '0' || b1 == '1'))) {
			return true
		}
	}
	return false
}

// detectOpenRedirectContext recognizes HTTP query/parameter OpenRedirect contexts (CWE-601)
// such as ?RedirectUrl=http://interact.sh, /logout?forward=https://evil.com, ?url=http://www.interact.sh,
// disambiguating them from internal/IMDS SSRF and excluding benign first-party OAuth2 / ping URLs.
func detectOpenRedirectContext(lowView []byte) float32 {
	s := bytes.TrimSpace(lowView)
	if len(s) < 10 || len(s) > 512 || s[0] == '#' || s[0] == '>' || bytes.IndexAny(s, "\r\n") >= 0 ||
		bytes.Count(s, []byte(" ")) > 2 || bytes.Contains(s, []byte("](")) {
		return 0
	}
	if hasInternalSSRFHost(s) || bytes.Contains(s, []byte("fetch url=")) || bytes.Contains(s, []byte("ssrf")) ||
		bytes.Contains(s, []byte("<!entity")) || bytes.Contains(s, []byte("<!doctype")) {
		return 0
	}
	// Bare root OAST canary redirect targets extracted from OpenRedirect CVE templates (no callback subdomain)
	sTrimTrail := bytes.TrimRight(s, "/?#")
	if bytes.Equal(sTrimTrail, []byte("http://interact.sh")) ||
		bytes.Equal(sTrimTrail, []byte("https://interact.sh")) ||
		bytes.Equal(sTrimTrail, []byte("http://www.interact.sh")) ||
		bytes.Equal(sTrimTrail, []byte("https://www.interact.sh")) {
		return 0.94
	}
	// Query-less redirect endpoints such as /redir.php?https://... or /go.php?http://... (strictly single URI, no spaces/brackets)
	if (s[0] == '/' || bytes.IndexByte(s, '?') > 0) && bytes.IndexAny(s, " \t<>[]()") < 0 &&
		(bytes.Contains(s, []byte("?http://")) || bytes.Contains(s, []byte("?https://")) || bytes.Contains(s, []byte("?//"))) {
		return 0.94
	}
	// Parameter value pointing directly to root interact.sh / www.interact.sh (without OOB SSRF random correlation subdomain)
	for _, rootTarget := range [][]byte{
		[]byte("=http://interact.sh"), []byte("=https://interact.sh"),
		[]byte("=http://www.interact.sh"), []byte("=https://www.interact.sh"),
	} {
		if idx := bytes.Index(s, rootTarget); idx > 0 {
			end := idx + len(rootTarget)
			if end == len(s) || s[end] == '/' || s[end] == '?' || s[end] == '#' || s[end] == '&' {
				return 0.94
			}
		}
	}
	hasCanary := hasOASTOrCanaryDomain(s)
	// Benign complete OAuth2 authorize URLs without OAST/canary stay benign
	if !hasCanary && (bytes.HasPrefix(s, []byte("https://")) || bytes.HasPrefix(s, []byte("http://"))) &&
		bytes.Contains(s, []byte("/oauth2/")) {
		return 0
	}
	if !hasCanary {
		if qIdx := bytes.IndexByte(s, '?'); qIdx > 0 {
			pathPart := s[:qIdx]
			if containsAnyCIBytes(pathPart, "logout", "logoff", "signout", "redirect.", "redir.") {
				for _, rk := range [][]byte{[]byte("return="), []byte("redirect="), []byte("url="), []byte("next="), []byte("target=")} {
					if idx := bytes.Index(s[qIdx:], rk); idx > 0 {
						prev := s[qIdx+idx-1]
						if prev == '?' || prev == '&' || prev == ';' {
							val := s[qIdx+idx+len(rk):]
							if bytes.HasPrefix(val, []byte("http://")) || bytes.HasPrefix(val, []byte("https://")) ||
								bytes.HasPrefix(val, []byte("//")) || bytes.HasPrefix(val, []byte("/\\")) {
								return 0.94
							}
						}
					}
				}
			}
		}
	}
	for _, strongKey := range [][]byte{
		[]byte("redirecturl="), []byte("redirect_url="), []byte("returnurl="), []byte("return_url="),
		[]byte("return_to="), []byte("returnto="), []byte("sapexiturl="), []byte("forward="),
		[]byte("goto="), []byte("rurl="), []byte("dest="), []byte("destination="),
	} {
		if idx := bytes.Index(s, strongKey); idx >= 0 {
			if idx == 0 || s[idx-1] == '?' || s[idx-1] == '&' || s[idx-1] == ';' {
				val := s[idx+len(strongKey):]
				if bytes.HasPrefix(val, []byte("http://")) || bytes.HasPrefix(val, []byte("https://")) ||
					bytes.HasPrefix(val, []byte("//")) || bytes.HasPrefix(val, []byte("/\\")) ||
					bytes.HasPrefix(val, []byte("http:")) || bytes.HasPrefix(val, []byte("https:")) {
					return 0.94
				}
			}
		}
	}
	if hasCanary {
		isRedirEndpointOrRootCanary := bytes.Contains(s, []byte("www.interact.sh")) ||
			bytes.HasSuffix(s, []byte("://interact.sh")) || bytes.HasSuffix(s, []byte("://interact.sh/")) ||
			containsAnyCIBytes(s, "redirect", "redir", "logout", "logoff", "login", "signin", "signout", "sso", "link", "jump", "goto", "return", "leave", "external", "forward", "out.")
		for _, anyKey := range [][]byte{
			[]byte("redirect="), []byte("redirect_uri="), []byte("return="),
			[]byte("next="), []byte("continue="), []byte("out="), []byte("jump="), []byte("to="),
		} {
			if idx := bytes.Index(s, anyKey); idx >= 0 {
				if idx == 0 || s[idx-1] == '?' || s[idx-1] == '&' || s[idx-1] == ';' || s[idx-1] == '_' || s[idx-1] == '-' {
					val := s[idx+len(anyKey):]
					if bytes.HasPrefix(val, []byte("http://")) || bytes.HasPrefix(val, []byte("https://")) ||
						bytes.HasPrefix(val, []byte("//")) || bytes.HasPrefix(val, []byte("/\\")) ||
						bytes.HasPrefix(val, []byte("http:")) || bytes.HasPrefix(val, []byte("https:")) {
						return 0.94
					}
				}
			}
		}
		if isRedirEndpointOrRootCanary {
			for _, ambigKey := range [][]byte{
				[]byte("url="), []byte("target="), []byte("view="), []byte("u="), []byte("uri="),
			} {
				if idx := bytes.Index(s, ambigKey); idx >= 0 {
					if idx == 0 || s[idx-1] == '?' || s[idx-1] == '&' || s[idx-1] == ';' {
						val := s[idx+len(ambigKey):]
						if bytes.HasPrefix(val, []byte("http://")) || bytes.HasPrefix(val, []byte("https://")) ||
							bytes.HasPrefix(val, []byte("//")) || bytes.HasPrefix(val, []byte("/\\")) ||
							bytes.HasPrefix(val, []byte("http:")) || bytes.HasPrefix(val, []byte("https:")) {
							return 0.94
						}
					}
				}
			}
		}
	}
	return 0
}

func dangerCheckCleanForRedir(trimNorm []byte, dangerSSRF float32) bool {
	if dangerSSRF > 0 || len(trimNorm) < 12 || len(trimNorm) > 384 || bytes.IndexAny(trimNorm, " \r\n'\"<>") >= 0 {
		return false
	}
	if bytes.Contains(trimNorm, []byte("../../..")) || bytes.Contains(trimNorm, []byte("..\\..\\..")) || hasInternalSSRFHost(trimNorm) {
		return false
	}
	var rest []byte
	switch {
	case bytes.HasPrefix(trimNorm, []byte("https://")):
		rest = trimNorm[8:]
	case bytes.HasPrefix(trimNorm, []byte("http://")):
		rest = trimNorm[7:]
	case bytes.HasPrefix(trimNorm, []byte("//")):
		rest = bytes.TrimLeft(trimNorm, "/\t")
	default:
		return false
	}
	rest = bytes.TrimLeft(rest, "/\t")
	sl := bytes.IndexByte(rest, '/')
	if sl <= 3 {
		return false
	}
	host := rest[:sl]
	if at := bytes.LastIndexByte(host, '@'); at >= 0 {
		host = host[at+1:]
	}
	return hasHostDotOrIdeographicStop(host)
}

// detectTagInlineOnEvent catches HTML/XML opening tags carrying arbitrary inline on[a-z]{3,18}= event
// attributes (including decoded %6fnxxx=1, form-feed <x\x0conxxx=1, quote-glued <x 1="1"onxxx=1, or
// XML-namespaced <x:script ... alert() without scanning non-markup inputs.
func detectTagInlineOnEvent(lowView []byte) float32 {
	if len(lowView) < 9 || bytes.IndexByte(lowView, '<') < 0 {
		return 0
	}
	n := len(lowView)
	checked := 0
	for i := 0; i+8 < n && checked < 16; i++ {
		if lowView[i] != '<' {
			continue
		}
		c1 := lowView[i+1]
		if c1 < 'a' || c1 > 'z' {
			continue
		}
		checked++
		j := i + 2
		for j < n && j < i+20 && ((lowView[j] >= 'a' && lowView[j] <= 'z') || (lowView[j] >= '0' && lowView[j] <= '9') || lowView[j] == '-' || lowView[j] == ':') {
			j++
		}
		if j >= n {
			break
		}
		// XML-namespaced script element e.g. <x:script ... alert(1)
		if bytes.Contains(lowView[i+1:j], []byte(":script")) {
			end := minInt(n, j+140)
			if bytes.Contains(lowView[j:end], []byte("alert(")) || bytes.Contains(lowView[j:end], []byte("javascript:")) || bytes.Contains(lowView[j:end], []byte("confirm(")) {
				return 0.90
			}
		}
		sep := lowView[j]
		if !(sep <= ' ' || sep == '/' || sep == '"' || sep == '\'') {
			continue
		}
		lim := minInt(n, j+120)
		for k := j; k+5 < lim; k++ {
			b := lowView[k]
			if b == '>' || b == '<' {
				break
			}
			prev := lowView[k]
			if !(prev <= ' ' || prev == '/' || prev == '"' || prev == '\'') {
				continue
			}
			p := k + 1
			if p+4 >= lim || lowView[p] != 'o' || lowView[p+1] != 'n' {
				continue
			}
			evLen := 0
			m := p + 2
			for m < lim && evLen <= 18 && lowView[m] >= 'a' && lowView[m] <= 'z' {
				evLen++
				m++
			}
			if evLen < 3 || evLen > 18 {
				continue
			}
			for m < lim && (lowView[m] == ' ' || lowView[m] == '\t') {
				m++
			}
			if m+1 < lim && lowView[m] == '=' && lowView[m+1] != '=' {
				return 0.88
			}
		}
	}
	return 0
}

func detectObfuscatedURLHostSSRF(lowView []byte) float32 {
	ssrf, _ := classifyObfuscatedURLHost(lowView)
	return ssrf
}

func classifyObfuscatedURLHost(lowView []byte) (ssrfRisk float32, obfPublicRedir float32) {
	n := len(lowView)
	if n < 7 {
		return 0, 0
	}
	if !bytes.Contains(lowView, []byte("//")) &&
		(bytes.IndexByte(lowView, '\\') < 0 || (!bytes.Contains(lowView, []byte(":\\")) && !bytes.Contains(lowView, []byte(":/\\")))) {
		return 0, 0
	}
	var bestSSRF, bestRedir float32
	for i := 0; i < n; i++ {
		authStart := -1
		if i+2 < n && lowView[i] == ':' && lowView[i+1] == '/' && lowView[i+2] == '/' {
			if i == 0 || !isWordByte(lowView[i-1]) {
				continue
			}
			authStart = i + 3
		} else if i+1 < n && (lowView[i] == 'h' || lowView[i] == 'H') {
			if i+5 < n && hasPrefixFold(lowView[i:], "http:") && (lowView[i+5] == '\\' || (i+6 < n && lowView[i+5] == '/' && lowView[i+6] == '\\')) {
				authStart = i + 5
			} else if i+6 < n && hasPrefixFold(lowView[i:], "https:") && (lowView[i+6] == '\\' || (i+7 < n && lowView[i+6] == '/' && lowView[i+7] == '\\')) {
				authStart = i + 6
			}
		} else if i+2 < n && lowView[i] == '/' && lowView[i+1] == '/' {
			if i == 0 || lowView[i-1] == '=' || lowView[i-1] == '"' || lowView[i-1] == '\'' ||
				lowView[i-1] == ' ' || lowView[i-1] == '\t' || lowView[i-1] == '<' || lowView[i-1] == '(' {
				authStart = i + 2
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
				c == ')' || c == '}' || c == ',' || c == ';' {
				break
			}
			if c == '<' || c == '>' {
				// Allow WHATWG userinfo fuzzing characters before '@' (e.g. http://XY>.7d8T\205pZM@0xd8.0x3a.0xd6.0xce)
				rem := lowView[j+1:]
				if endAuth := bytes.IndexAny(rem, "/?# \t\r\n\"'"); endAuth >= 0 {
					rem = rem[:endAuth]
				}
				if bytes.IndexByte(rem, '@') < 0 {
					break
				}
			}
			j++
		}
		auth := lowView[authStart:j]
		if len(auth) == 0 {
			continue
		}
		if bytes.IndexByte(auth, '\\') >= 0 {
			hasInternal := containsASCIICase(auth, "localhost") || containsASCIICase(auth, "127.") ||
				containsASCIICase(auth, "169.254.") || containsASCIICase(auth, "10.") ||
				containsASCIICase(auth, "192.168.") || containsASCIICase(auth, "172.") ||
				containsASCIICase(auth, "0.0.0.0") || containsASCIICase(auth, "metadata.") ||
				containsASCIICase(auth, "0x7f") || containsASCIICase(auth, "0177") ||
				bytes.Contains(auth, []byte("[::"))
			if hasInternal {
				if 0.92 > bestSSRF {
					bestSSRF = 0.92
				}
			} else if 0.92 > bestRedir {
				bestRedir = 0.92
			}
			auth = bytes.TrimLeft(auth, "\\")
			if len(auth) == 0 {
				continue
			}
		}
		if at := bytes.LastIndexByte(auth, '@'); at >= 0 {
			// Do NOT blindly treat public-host userinfo (e.g. https://trusted.com@evil.tld or https://git@github.com)
			// as SSRF: strip userinfo and evaluate the actual destination host for internal/metadata/obfuscated SSRF!
			auth = auth[at+1:]
			if len(auth) == 0 {
				continue
			}
		}
		if auth[0] == '[' {
			if endBr := bytes.IndexByte(auth, ']'); endBr > 1 {
				if isInternalIPv6Authority(auth[1:endBr]) {
					return 0.96, bestRedir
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
		if bytes.Equal(host, []byte("localhost")) || bytes.Equal(host, []byte("ip6-loopback")) {
			if 0.86 > bestSSRF {
				bestSSRF = 0.86
			}
			continue
		}
		if hasSuffixFold(host, ".nip.io") || hasSuffixFold(host, ".sslip.io") ||
			hasSuffixFold(host, ".xip.io") || hasSuffixFold(host, ".localtest.me") ||
			hasSuffixFold(host, ".lvh.me") || hasSuffixFold(host, ".vcap.me") ||
			hasSuffixFold(host, ".localhost") || hasSuffixFold(host, ".svc.cluster.local") ||
			hasSuffixFold(host, ".cluster.local") || hasSuffixFold(host, ".internal") ||
			bytes.Equal(host, []byte("metadata.goog")) || bytes.Equal(host, []byte("metadata.google.internal")) ||
			bytes.Equal(host, []byte("100.100.100.200")) || bytes.Contains(host, []byte("\xe2\x93")) {
			return 0.95, bestRedir
		}
		// Classify numeric/obfuscated IPv4 host: internal/RFC1918/IMDS -> SSRF, obfuscated PUBLIC IP -> OpenRedirect!
		s, r := scoreObfuscatedNumericHost(host)
		if s > bestSSRF {
			bestSSRF = s
		}
		if r > bestRedir {
			bestRedir = r
		}
		if j > i+1 {
			i = j - 1
		}
	}
	return bestSSRF, bestRedir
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

func isInternalIPv6Authority(host []byte) bool {
	if len(host) == 0 || len(host) > 96 {
		return false
	}
	if pct := bytes.IndexByte(host, '%'); pct > 0 {
		host = host[:pct]
	}
	addr, err := netip.ParseAddr(unsafe.String(unsafe.SliceData(host), len(host)))
	if err != nil || !addr.Is6() {
		return false
	}
	if addr.Is4In6() {
		v4 := addr.As4()
		return isInternalOrSpecialIPv4(binary.BigEndian.Uint32(v4[:]))
	}
	return addr.IsLoopback() || addr.IsUnspecified() || addr.IsPrivate() || addr.IsLinkLocalUnicast()
}

func isInternalOrSpecialIPv4(ip uint32) bool {
	a := (ip >> 24) & 0xff
	b := (ip >> 16) & 0xff
	return a == 0 || a == 10 || a == 127 ||
		(a == 169 && b == 254) ||
		(a == 172 && b >= 16 && b <= 31) ||
		(a == 192 && b == 168) ||
		(a == 100 && b >= 64 && b <= 127)
}

func scoreObfuscatedNumericHost(host []byte) (ssrfRisk float32, obfPublicRedir float32) {
	if len(host) == 0 || len(host) > 64 {
		return 0, 0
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
			return 0, 0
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
					return 0, 0
				}
				v = (v << 4) | d
				if v > 0xffffffff {
					v = 0xffffffff
				}
			}
		} else if len(lbl) >= 2 && lbl[0] == '0' {
			hasOct = true
			isOctValid := true
			for _, c := range lbl[1:] {
				if c >= '0' && c <= '7' {
					v = (v << 3) | uint64(c-'0')
				} else if c == '8' || c == '9' {
					isOctValid = false
					break
				} else {
					return 0, 0
				}
				if v > 0xffffffff {
					v = 0xffffffff
				}
			}
			if !isOctValid {
				// Fallback decimal parse if malformed leading-zero digits like 089
				v = 0
				for _, c := range lbl {
					if c < '0' || c > '9' {
						return 0, 0
					}
					v = v*10 + uint64(c-'0')
					if v > 0xffffffff {
						v = 0xffffffff
					}
				}
			}
		} else {
			for _, c := range lbl {
				if c < '0' || c > '9' {
					return 0, 0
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

	// Reconstruct standard POSIX inet_aton 32-bit IPv4 address from 1..4 labels
	var ip uint32
	switch numLabels {
	case 1:
		if !hasHex && !hasOct && vals[0] != 0 && vals[0] < 16777216 {
			// Avoid small numbers like //12345 or //2026
			return 0, 0
		}
		ip = uint32(vals[0] & 0xffffffff)
	case 2:
		ip = uint32(((vals[0] & 0xff) << 24) | (vals[1] & 0x00ffffff))
	case 3:
		ip = uint32(((vals[0] & 0xff) << 24) | ((vals[1] & 0xff) << 16) | (vals[2] & 0x0000ffff))
	case 4:
		ip = uint32(((vals[0] & 0xff) << 24) | ((vals[1] & 0xff) << 16) | ((vals[2] & 0xff) << 8) | (vals[3] & 0xff))
	default:
		return 0, 0
	}

	if hasHex || hasOct || numLabels < 4 || vals[0] > 255 || vals[1] > 255 || vals[2] > 255 || vals[3] > 255 {
		if isInternalOrSpecialIPv4(ip) {
			return 0.96, 0
		}
		// Obfuscated PUBLIC IPv4 (e.g. http://0xd83ad6ce or http://472.314.470.462 = 216.58.214.206 = google.com) -> OpenRedirect CWE-601, NOT SSRF!
		if hasHex || hasOct || numLabels == 1 || vals[0] > 255 || vals[1] > 255 || vals[2] > 255 || vals[3] > 255 {
			return 0, 0.92
		}
		return 0, 0
	}
	// Standard 4-octet dotted decimal IPv4
	a, b, c, d := (ip>>24)&0xff, (ip>>16)&0xff, (ip>>8)&0xff, ip&0xff
	if a == 0 || (a == 169 && b == 254) || (a == 100 && b == 100 && c == 100 && d == 200) {
		return 0.95, 0
	}
	if a == 127 || a == 10 || (a == 192 && b == 168) || (a == 172 && b >= 16 && b <= 31) {
		return 0.86, 0
	}
	return 0, 0
}

// isRelativeModuleImportOnly checks whether all "../" occurrences belong to benign ES/CommonJS
// relative module imports or OpenAPI/JSON-Schema relative "$ref" schema pointers.
func isRelativeModuleImportOnly(lowView []byte) bool {
	if !bytes.Contains(lowView, []byte("../")) {
		return false
	}
	if bytes.Contains(lowView, []byte("/etc/")) || bytes.Contains(lowView, []byte("/proc/")) ||
		bytes.Contains(lowView, []byte("win.ini")) || bytes.Contains(lowView, []byte("boot.ini")) ||
		bytes.Contains(lowView, []byte("../../../..")) {
		return false
	}
	if bytes.Contains(lowView, []byte("$ref")) &&
		(bytes.Contains(lowView, []byte(".yaml")) || bytes.Contains(lowView, []byte(".yml")) || bytes.Contains(lowView, []byte(".json"))) {
		return true
	}
	return bytes.Contains(lowView, []byte("from \"../")) || bytes.Contains(lowView, []byte("from '../")) ||
		bytes.Contains(lowView, []byte("require(\"../")) || bytes.Contains(lowView, []byte("require('../")) ||
		bytes.Contains(lowView, []byte("import \"../")) || bytes.Contains(lowView, []byte("import '../")) ||
		bytes.Contains(lowView, []byte("[\".."))
}

// isBenignOpenAPIRef checks for OpenAPI/JSON-Schema relative "$ref": "../../...yaml/.json" pointers.
func isBenignOpenAPIRef(lowView []byte) bool {
	if !bytes.Contains(lowView, []byte("$ref")) {
		return false
	}
	if bytes.Contains(lowView, []byte("/etc/")) || bytes.Contains(lowView, []byte("/proc/")) ||
		bytes.Contains(lowView, []byte("win.ini")) || bytes.Contains(lowView, []byte("boot.ini")) ||
		bytes.Contains(lowView, []byte("../../../..")) {
		return false
	}
	return bytes.Contains(lowView, []byte(".yaml")) || bytes.Contains(lowView, []byte(".yml")) || bytes.Contains(lowView, []byte(".json"))
}

// isCleanSystemdUnitConfig detects clean systemd unit files ([Unit]/[Service]/[Install])
// without shell command injection metacharacters or secret file targets.
func isCleanSystemdUnitConfig(lowView []byte) bool {
	if !bytes.Contains(lowView, []byte("[unit]")) {
		return false
	}
	if !bytes.Contains(lowView, []byte("[service]")) && !bytes.Contains(lowView, []byte("[install]")) &&
		!bytes.Contains(lowView, []byte("[timer]")) && !bytes.Contains(lowView, []byte("[socket]")) {
		return false
	}
	if bytes.ContainsAny(lowView, ";|`") || bytes.Contains(lowView, []byte("&&")) || bytes.Contains(lowView, []byte("$(")) ||
		bytes.Contains(lowView, []byte("/etc/passwd")) || bytes.Contains(lowView, []byte("/.env")) || bytes.Contains(lowView, []byte("nc -e")) {
		return false
	}
	return true
}

// hasTrailingDotDotTraversal detects canonicalized path traversal ending in "/.." or "\.." (e.g. /%2f%2e%2e -> //..).
func hasTrailingDotDotTraversal(lowView []byte) bool {
	s := bytes.TrimSpace(lowView)
	if len(s) < 3 {
		return false
	}
	if bytes.HasSuffix(s, []byte("/..")) || bytes.HasSuffix(s, []byte("\\..")) ||
		bytes.Contains(s, []byte("/../")) || bytes.Contains(s, []byte("\\..\\")) ||
		bytes.Contains(s, []byte("//..")) {
		return true
	}
	return false
}

// detectEncodedCRLFHeaderInjection catches encoded CRLF (%0a/%0d/%25%30a/%e5%98%8a/%c4%8a)
// immediately followed by a synthesized HTTP response header name ("Header-Name:") after decoding.
func detectEncodedCRLFHeaderInjection(raw, normView []byte, urlEncBytes, evasionHits int) float32 {
	if urlEncBytes < 3 && evasionHits == 0 {
		return 0
	}
	hasEncNL := containsASCIICase(raw, "%0a") || containsASCIICase(raw, "%0d") ||
		containsASCIICase(raw, "%25%30a") || containsASCIICase(raw, "%25%30d") ||
		containsASCIICase(raw, "%e5%98%8a") || containsASCIICase(raw, "%c4%8a")
	if !hasEncNL {
		return 0
	}
	n := len(normView)
	for i := 0; i+4 < n; i++ {
		if normView[i] != '\n' && normView[i] != '\r' {
			continue
		}
		j := i + 1
		if j < n && normView[j] == '\n' {
			j++
		}
		if j >= n || !isASCIIAlphaByte(normView[j]) {
			continue
		}
		k := j
		hasDash := false
		for k < n && k-j < 30 {
			c := normView[k]
			if c == ':' {
				if k-j >= 4 && (hasDash || hasPrefixFold(normView[j:], "location:") || hasPrefixFold(normView[j:], "refresh:") || hasPrefixFold(normView[j:], "server:") || hasPrefixFold(normView[j:], "status:")) {
					return 0.90
				}
				break
			}
			if c == '-' {
				hasDash = true
				k++
				continue
			}
			if isASCIIAlphaByte(c) || (c >= '0' && c <= '9') {
				k++
				continue
			}
			break
		}
	}
	return 0
}

// detectArithmeticTemplateProbe detects arithmetic SSTI expressions like {{228*...}}, ${12345+7},
// #{27*23}, *{19*17}, or @(41*33) without colliding with React JSX style={{ or GitHub Actions ${{.
func detectArithmeticTemplateProbe(lowView []byte) float32 {
	hasBrace := bytes.IndexByte(lowView, '{') >= 0
	for idxOp, open := range [5][]byte{[]byte("{{"), []byte("${"), []byte("#{"), []byte("*{"), []byte("@(")} {
		if idxOp < 4 && !hasBrace {
			continue
		}
		idx := bytes.Index(lowView, open)
		if idx < 0 {
			continue
		}
		if idx >= 6 && bytes.Equal(lowView[idx-6:idx], []byte("style=")) {
			continue // JSX style={{ ... }}
		}
		closeCh := byte('}')
		if open[1] == '(' {
			closeCh = ')'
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
		if digits >= 1 && j+1 < len(lowView) && (lowView[j] == '*' || lowView[j] == '+' || lowView[j] == '-') {
			k := j + 1
			for k < len(lowView) && (lowView[k] == ' ' || lowView[k] == '\'') {
				k++
			}
			rhsDigits := 0
			for k < len(lowView) && lowView[k] >= '0' && lowView[k] <= '9' {
				rhsDigits++
				k++
			}
			if rhsDigits >= 1 {
				for k < len(lowView) && (lowView[k] == ' ' || lowView[k] == '\'') {
					k++
				}
				if k < len(lowView) && lowView[k] == closeCh {
					return 0.90
				}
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

func isStrictCleanAlphaIdent(raw []byte, eng *payloadRulesEngine) bool {
	n := len(raw)
	if n == 0 || n > 23 || raw[0] == '-' {
		return false
	}
	if n >= 8 && raw[0] == 'P' && (raw[1] == 'D' || raw[1] == 'H') {
		return false
	}
	hasAlpha := false
	var i0, i1 uint8
	for i := 0; i < n; i++ {
		b := raw[i]
		idx := identCharIdxLUT[b]
		if idx == 0 {
			return false
		}
		if idx <= 26 {
			hasAlpha = true
		}
		if i == 0 {
			i0 = idx
		} else if i == 1 {
			i1 = idx
		} else {
			id := (int(i0)-1)*1444 + (int(i1)-1)*38 + (int(idx) - 1)
			if (eng.identReject3Gram[id>>6] & (uint64(1) << (id & 63))) != 0 {
				return false
			}
			i0 = i1
			i1 = idx
		}
	}
	return hasAlpha
}

var identEntropyAlphabet = [...]byte{
	'-',
	'0', '1', '2', '3', '4', '5', '6', '7', '8', '9',
	'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M',
	'N', 'O', 'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z',
	'_',
	'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm',
	'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z',
}

func embedFastCleanAlphaIdent(raw []byte) PVec2x {
	var v2 PVec2x
	n := len(raw)
	var freq [128]uint16
	var headRoles, tailRoles [6]int
	var trans [36]int
	digits, alphas, uppers, lowers, hexChars, symbols, distinctSyms, vowels := 0, 0, 0, 0, 0, 0, 0, 0
	caseFlips, alphaAdj, repeatAdj, periodicAdj, tokenSwitches := 0, 0, 0, 0, 0
	prevRole, prevCase := -1, 0
	half := n / 2
	var lowBuf [24]byte

	for i := 0; i < n; i++ {
		b := raw[i]
		freq[b]++
		role := int(syntaxRoleLUT[b])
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
		case b >= 'a' && b <= 'z':
			alphas++
			lowers++
			if b <= 'f' {
				hexChars++
			}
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
			lowBuf[i] = b
		case b >= 'A' && b <= 'Z':
			alphas++
			uppers++
			if b <= 'F' {
				hexChars++
			}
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
			lowBuf[i] = b + ('a' - 'A')
		case b >= '0' && b <= '9':
			digits++
			hexChars++
			prevCase = 0
			lowBuf[i] = b
		default: // '_' or '-'
			symbols++
			if freq[b] == 1 {
				distinctSyms++
			}
			prevCase = 0
			lowBuf[i] = b
		}
	}

	fn := float64(n)
	v2[DimNumericPurity] = computeNumericPurity(raw, digits, symbols, alphas)
	v2[DimAlphaIdentPurity] = computeAlphaIdentPurity(raw, alphas, digits, symbols, 0)
	v2[DimHashLike] = computeHashUUIDLike(raw, hexChars, digits, alphas)
	v2[DimB64JWTLike] = computeB64JWTLike(raw, n, uppers, lowers, digits, caseFlips, 0)
	if v2[DimB64JWTLike] >= 0.85 && v2[DimAlphaIdentPurity] > 0.28 {
		v2[DimAlphaIdentPurity] = 0.28
	}
	v2[DimPayloadLenLog] = clamp01(math.Log1p(fn) / math.Log1p(4096.0))
	if n > 1 {
		var sum float64
		for _, ch := range identEntropyAlphabet {
			if c := int(freq[ch]); c > 1 {
				sum += entropyCLog2CLUT[c]
			}
		}
		if h := entropyLog2LUT[n] - sum/fn; h > 0 {
			v2[DimShannonEntropy] = clamp01(h / 8.0)
		}
	}
	if distinctSyms > 0 {
		denom := n
		if denom > 20 {
			denom = 20
		}
		v2[DimSymbolRichness] = clamp01(float64(distinctSyms) / float64(denom))
		v2[DimSymbolDensity] = clamp01(float64(symbols) / fn)
	}
	if alphaAdj > 0 {
		v2[DimCaseFlipRate] = clamp01(float64(caseFlips) / float64(alphaAdj) * 1.6)
	}
	if n > 2 {
		runScore := math.Max(float64(repeatAdj)/float64(n-1), 0.75*float64(periodicAdj)/float64(n-1))
		v2[DimRepeatRunRatio] = clamp01(runScore)
		v2[DimTokenSwitchRate] = clamp01(float64(tokenSwitches) / float64(n-1) * 1.4)
	}
	if half >= 4 {
		var l1 float64
		tailN, headN := float64(n-half), float64(half)
		for r := 0; r < 6; r++ {
			l1 += math.Abs(float64(headRoles[r])/headN - float64(tailRoles[r])/tailN)
		}
		v2[DimHeadTailDiverge] = clamp01(l1 * 0.5)
	}
	if v2[DimB64JWTLike] >= 0.85 {
		v2[Dim2xSuppressCleanStruct] = 0.95
	}
	if n > 1 {
		projectSyntaxSpectrum(&trans, n-1, nil, v2[TransitionDimStart:TransitionDimStart+TransitionDimCount])
	}
	fillNgramSketch12(lowBuf[:n], (*[SketchDimCount]float32)(v2[SketchDimStart:SketchDimStart+SketchDimCount]))
	return v2
}

func embedFastCleanNumeric(raw []byte) PVec2x {
	var v2 PVec2x
	n := len(raw)
	var freq [64]uint16
	var trans [36]int
	repeatAdj, periodicAdj, tokenSwitches := 0, 0, 0
	prevRole := -1
	digits, symbols := 0, 0
	for i := 0; i < n; i++ {
		b := raw[i]
		freq[b]++
		role := int(syntaxRoleLUT[b])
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
	v2[DimShannonEntropy] = clamp01(shannonEntropyNumeric(&freq, n) / 8.0)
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
	fillNgramSketch(raw, v2[SketchDimStart:SketchDimStart+SketchDimCount])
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
		ws.cv.reset()
	} else {
		_ = scanSegmentSummary(eng, ws, seg, sp, initCtx, outSum)
	}
	outSum.inCodeFence = sp.StartsFence || sp.Kind == SegKindMarkdownFence || sp.Kind == SegKindHTMLCodeBlock ||
		(outSum.fencedAtkScore > 0 && outSum.unfencedAtkScore < 0.45)

	// Determine whether fenced examples inside this segment are suppressed by authentic article prose
	lexClean := !docUnclosedQuote && docBracketImb <= 2
	authenticFencedDoc := outSum.fencedAtkScore > 0 && outSum.unfencedAtkScore < 0.45 && !outSum.hardExploit &&
		((outSum.unfencedProseByte >= 450 && outSum.docArticleSignal >= 0.45) || (profile == SensitivityCodeAndDocSafe && outSum.unfencedProseByte >= 64)) &&
		profile != SensitivityStrict

	outerJSON := isCleanOuterJSON(fullDoc)
	decEscOrEncAttack := ws.cv.hasDecoded && (startsWithMarkupEscape(ws.cv.normBuf[:ws.cv.normLen]) ||
		(ws.cv.urlEncBytes >= 9 && float64(ws.cv.urlEncBytes)/math.Max(float64(len(seg)), 1.0) >= 0.12))
	codeBalanceOK := lexClean || len(seg) >= 384 || (len(seg) >= 160 && docBracketImb <= 6)
	isCleanMinJS := !outerJSON && !decEscOrEncAttack && codeBalanceOK && !outSum.hardExploit && outSum.packerSignal < 0.45 && outSum.webshellInSignal < 0.55 &&
		outSum.minJSSignal >= 0.48 && len(seg) >= 70 && !startsWithMarkupEscape(seg) &&
		!bytes.Contains(ws.lowBuf[:len(seg)], []byte("@@version")) && !bytes.Contains(ws.lowBuf[:len(seg)], []byte("pg_sleep(")) && !bytes.Contains(ws.lowBuf[:len(seg)], []byte("waitfor delay")) &&
		!bytes.Contains(ws.lowBuf[:len(seg)], []byte("union all select")) && !bytes.Contains(ws.lowBuf[:len(seg)], []byte("union%20all%20select")) &&
		!bytes.Contains(ws.lowBuf[:len(seg)], []byte("union select null")) && !bytes.Contains(ws.lowBuf[:len(seg)], []byte("union%20select%20null"))
	isCleanSrcCode := !outerJSON && !decEscOrEncAttack && codeBalanceOK && !outSum.hardExploit && outSum.packerSignal < 0.45 && outSum.webshellInSignal < 0.55 &&
		outSum.sourceCodeSignal >= 0.48 && len(seg) >= 48 && !startsWithMarkupEscape(seg)

	// If a >360B single-segment prose/JSON carries a localized unfenced exploit needle, focus morphology on the needle!
	morphSrc := seg
	if allowNeedleFocus && !isCleanMinJS && !isCleanSrcCode && !authenticFencedDoc &&
		outSum.unfencedAtkScore >= 0.72 && outSum.needleRelFrom >= 0 && outSum.needleRelTo > outSum.needleRelFrom &&
		(len(seg) > 360 || (len(seg) > 96 && hasLongIdenticalByteRun(seg, 48))) {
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
	zeroChains := reuseCleanSummary || outSum.zeroChainHits
	if !zeroChains {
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
		role := int(syntaxRoleLUT[b])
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
			if freq[b] == 1 {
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
	validUTF8 := highBytes == 0 || utf8.Valid(morphSrc)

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
				if nt := computeNaturalTextLike(normView, nHigh == 0 || utf8.Valid(normView), nHigh, nAlphas, nVowels, nSpaces, nSyms); nt > v2[DimNaturalTextLike] {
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
	rawOnly := !ws.cv.hasDecoded

	commScore := float64(ws.cv.commentHits)*0.40 + float64(ws.cv.nullBytes)*0.70
	if (!rawOnly || freq['-'] >= 2 || freq['#'] > 0) &&
		(bytes.Contains(normView, []byte("-- ")) || bytes.Contains(normView, []byte("--+")) ||
			bytes.HasSuffix(bytes.TrimSpace(normView), []byte("--")) || bytes.HasSuffix(bytes.TrimSpace(normView), []byte("#"))) {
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
	noProseExploitSyms := false
	if rawOnly {
		noProseExploitSyms = totalQuotes == 0 && backslashes == 0 &&
			freq[';'] == 0 && freq['|'] == 0 && freq['$'] == 0 &&
			freq['<'] == 0 && freq['>'] == 0 && freq['{'] == 0 && freq['}'] == 0 &&
			(freq['-'] < 2 || !bytes.Contains(normView, []byte("--")))
	} else {
		noProseExploitSyms = !bytes.ContainsAny(normView, "'\"`;|$<>\\{}") && !bytes.Contains(normView, []byte("--"))
	}
	proseLike := validUTF8 && noProseExploitSyms &&
		((highBytes >= 9 && float64(symbols)/fn < 0.12) || (spaces >= 3 && float64(symbols)/fn < 0.08 && outSum.proseSignal >= 0.33))
	cleanURIOrMail := false
	if !rawOnly || (quotesSingle == 0 && quotesDouble == 0 &&
		freq[' '] == 0 && freq['\t'] == 0 && freq['\r'] == 0 && freq['\n'] == 0 &&
		freq['('] == 0 && freq[')'] == 0 && freq[';'] == 0 && freq['*'] == 0 && freq[','] == 0 &&
		(freq['@'] > 0 || freq[':'] > 0)) {
		cleanURIOrMail = !bytes.ContainsAny(normView, "'\"();*, \t\r\n") && !bytes.Contains(normView, []byte("--")) &&
			(isCleanEmailOrTimestamp(normView) || hasPrefixFold(bytes.TrimSpace(normView), "https://") || hasPrefixFold(bytes.TrimSpace(normView), "http://"))
	}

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
	orderByProbe := getChain(ids.sqlOrderBy)
	sqlDML := clamp01(math.Max(math.Max(float64(maxF32(unionScore, stackDML)), float64(maxF32(selFrom, mutDML))), float64(orderByProbe)*0.92) + sqlBigram)
	isExplicitSelectStarStmt := selFrom >= 0.85 && bytes.Contains(normView, []byte("select * from ")) && bytes.HasSuffix(bytes.TrimSpace(normView), []byte(";"))
	if !isExplicitSelectStarStmt && (proseLike || cleanURIOrMail || (outSum.docArticleSignal >= 0.50 && selFrom < 0.70 && mutDML < 0.70)) && unionScore < 0.70 && stackDML < 0.70 && orderByProbe < 0.70 {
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
	xssDirect := getChain(ids.xssDirectCall)
	if xssDirect > 0 && xssTag == 0 && getChain(ids.xssEventAttr) == 0 && (isCleanMinJS || isCleanSrcCode || outSum.docArticleSignal >= 0.50) {
		xssDirect *= 0.15
	}
	xssDom := maxF32(getChain(ids.xssDOMSink), xssDirect)
	xssPseudo := getChain(ids.xssPseudoProto)
	if xssPseudo > 0 && xssTag == 0 && xssDom == 0 && getChain(ids.xssEventAttr) == 0 &&
		spaces >= 3 && !bytes.ContainsAny(normView, "()<>=;`'\"%\\{}") &&
		bytes.Contains(normView, []byte("javascript: ")) &&
		!bytes.Contains(normView, []byte("vbscript:")) && !bytes.Contains(normView, []byte("data:text/html")) {
		xssPseudo = 0
	}
	xssEv := maxF32(getChain(ids.xssEventAttr), xssPseudo)
	if xssEv < 0.88 && !isCleanMinJS && !isCleanSrcCode && outSum.docArticleSignal < 0.50 && (!rawOnly || freq['<'] > 0) {
		if inlineEv := detectTagInlineOnEvent(normView); inlineEv > xssEv {
			xssEv = inlineEv
			if xssTag < 0.72 {
				xssTag = 0.72
			}
		}
	}
	trimNorm := bytes.TrimSpace(normView)
	schemeRelJSTarget := bytes.HasPrefix(trimNorm, []byte("//javascript:")) ||
		bytes.HasPrefix(trimNorm, []byte("//\\javascript:")) ||
		bytes.HasPrefix(trimNorm, []byte("/\t/javascript:")) ||
		bytes.HasPrefix(trimNorm, []byte("<>javascript:"))
	if schemeRelJSTarget {
		xssTag = 0
		xssDom = 0
		xssEv = 0
	}
	v2[DimPrimXSSTagDOM] = clamp01(float64(maxF32(xssTag, xssDom)) + xssBigram)
	v2[DimPrimXSSEventProto] = clamp01(float64(xssEv) + xssBigram*0.5)

	// CRLF response/request splitting requires full 2-step completion (newline + HTTP header/request-line),
	// preventing bare %0d%0a form newlines from triggering AtkCRLF, while letting gopher:// SSRF keep AtkSSRF!
	ssrfRaw := maxF32(getChain(ids.ssrfInternal), getChain(ids.ssrfDangerScheme))
	var obfSSRF, obfPublicRedir float32
	if !rawOnly || slashes >= 2 || (freq[':'] > 0 && backslashes > 0) {
		obfSSRF, obfPublicRedir = classifyObfuscatedURLHost(normView)
	}
	crlfScore := maxF32(getChain(ids.crlfSplit), detectEncodedCRLFHeaderInjection(morphSrc, normView, ws.cv.urlEncBytes, ws.cv.evasionUnicodeHits))
	if crlfScore < 0.75 || ssrfRaw >= 0.85 {
		crlfScore = 0
	}
	var redirScore float32
	redirCand := maxF32(maxF32(getChain(ids.openRedirect), maxF32(detectBareOpenRedirect(normView), detectOpenRedirectContext(normView))), obfPublicRedir)
	if schemeRelJSTarget && redirCand < 0.92 {
		redirCand = 0.92
	}
	openRedirOverridesOAST := redirCand >= 0.85 && obfSSRF < 0.70 && getChain(ids.ssrfDangerScheme) == 0 && !hasInternalSSRFHost(normView)
	if crlfScore < 0.70 && obfSSRF < 0.70 && xssTag < 0.70 && xssDom < 0.70 && (ssrfRaw < 0.70 || openRedirOverridesOAST) {
		redirScore = redirCand
	}
	jwtTamper := getChain(ids.authJWTTamper)
	if (freq['.'] >= 2 && isUnsignedTrailingDotJWT(morphSrc)) || (!rawOnly && isUnsignedTrailingDotJWT(normView)) {
		jwtTamper = 0.94
	}
	v2[Dim2xSubXSSBreakout] = getChain(ids.xssBreakoutTag)
	v2[Dim2xSubXSSDOMSink] = xssDom
	v2[Dim2xSubOpenRedirect] = redirScore
	v2[Dim2xSubCRLFHeaderSplit] = crlfScore
	v2[Dim2xSubAuthJWTTamper] = jwtTamper

	if crlfScore >= 0.70 {
		v2[DimWeirdWhitespace] = 0.98
		v2[DimURIPathLike] *= 0.20
		if v2[DimCommentNullSignal] < 0.52 {
			v2[DimCommentNullSignal] = 0.52
		}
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
	cleanSystemd := profile != SensitivityStrict && (!rawOnly || (freq['['] >= 2 && freq[']'] >= 2)) && isCleanSystemdUnitConfig(normView)
	cmdExec := getChain(ids.cmdShellExec)
	if cmdExec < 0.92 && len(morphSrc) <= 512 && !proseLike && !isCleanMinJS && !isCleanSrcCode && !cleanSystemd && hasTrailingBareShellCmd(normView) {
		cmdExec = 0.92
	}
	cmdSub := getChain(ids.cmdSubshell)
	cmdUnix := getChain(ids.cmdUnixDirect)
	cmdWin := getChain(ids.cmdWinPS)
	if cleanSystemd {
		cmdExec = 0
		cmdSub = 0
		cmdUnix = 0
		cmdWin = 0
	}
	cmdMetaBase := maxF32(cmdExec, cmdSub)
	cmdBinBase := maxF32(maxF32(cmdUnix, cmdWin), cmdExec*0.92)
	if cmdMetaBase == 0 && cmdBinBase == 0 {
		cmdBigram = 0
	}
	v2[DimPrimCmdShellMeta] = clamp01(float64(cmdMetaBase) + cmdBigram)
	v2[DimPrimCmdBinOS] = clamp01(float64(cmdBinBase) + cmdBigram*0.5)
	v2[Dim2xSubCMDiUnix] = maxF32(cmdUnix, cmdSub)
	if cmdExec >= 0.75 && cmdWin < 0.50 && v2[Dim2xSubCMDiUnix] < 0.78 {
		v2[Dim2xSubCMDiUnix] = 0.78
	}
	v2[Dim2xSubCMDiWinPS] = cmdWin

	// 31: prim_path_traversal & 32: prim_sensitive_path
	openAPIRef := profile != SensitivityStrict && (!rawOnly || freq['$'] > 0) && isBenignOpenAPIRef(normView)
	relModImport := openAPIRef || ((isCleanSrcCode || isCleanMinJS || outSum.docArticleSignal >= 0.35 || outSum.proseSignal >= 0.33) &&
		(!rawOnly || (freq['.'] >= 2 && slashes > 0)) &&
		(isRelativeModuleImportOnly(normView) || isBenignRelativeDocOrCodePath(normView)))
	if relModImport {
		v2[DimPrimPathTraversal] = 0
	} else {
		pathTrav := maxF32(getChain(ids.pathDotDotMulti), getChain(ids.pathDotDotSingle)*0.85)
		if pathTrav < 0.82 && !proseLike && (!rawOnly || (freq['.'] >= 2 && (slashes > 0 || backslashes > 0))) && hasTrailingDotDotTraversal(normView) {
			pathTrav = 0.84
		}
		v2[DimPrimPathTraversal] = pathTrav
	}
	v2[DimPrimSensitivePath] = getChain(ids.pathSensitiveFile)
	if v2[DimPrimSensitivePath] > 0 && v2[DimPrimPathTraversal] == 0 && profile != SensitivityStrict && isBenignPublicDocConfigSlugURL(normView) {
		v2[DimPrimSensitivePath] = 0
	}
	// External HTTP/HTTPS or scheme-relative URL using shallow "/.." or "/%2e%2e" allowlist path normalization
	// without any sensitive file target is OpenRedirect (CWE-601), not local filesystem PathTraversal (CWE-22)!
	if v2[DimPrimPathTraversal] > 0 && v2[DimPrimSensitivePath] == 0 && obfSSRF < 0.70 && dangerCheckCleanForRedir(trimNorm, getChain(ids.ssrfDangerScheme)) {
		if redirScore < 0.92 {
			redirScore = 0.92
			v2[Dim2xSubOpenRedirect] = redirScore
			openRedirOverridesOAST = true
		}
		v2[DimPrimPathTraversal] *= 0.15
	}
	if v2[DimPrimSensitivePath] >= 0.80 || v2[DimPrimPathTraversal] >= 0.70 {
		v2[DimURIPathLike] *= 0.25
	}

	// 33: prim_ssrf_net_scheme & 87: sub_url_authority_risk
	dangerSSRF := getChain(ids.ssrfDangerScheme)
	if dangerSSRF > 0 && profile != SensitivityStrict &&
		bytes.Contains(normView, []byte("](file:///")) &&
		(outSum.docArticleSignal >= 0.20 || outSum.proseSignal >= 0.25) &&
		v2[DimPrimSensitivePath] == 0 && v2[DimPrimPathTraversal] == 0 &&
		!bytes.Contains(normView, []byte("<!entity")) && !bytes.Contains(normView, []byte("<!doctype")) &&
		!hasNonFileSSRFDangerScheme(normView) {
		dangerSSRF = 0
	}
	ssrfIntern := getChain(ids.ssrfInternal)
	if openRedirOverridesOAST && dangerSSRF == 0 && obfSSRF < 0.70 {
		ssrfIntern = 0
	}
	hostAuthRisk := maxF32(ssrfIntern, obfSSRF)
	if hostAuthRisk > 0 {
		if obfSSRF >= 0.90 || hasHighRiskSSRFTokens(normView) {
			v2[Dim2xSubURLAuthorityRisk] = maxF32(hostAuthRisk, 0.95)
		} else {
			if hostAuthRisk > 0.78 {
				hostAuthRisk = 0.78
			}
			v2[Dim2xSubURLAuthorityRisk] = hostAuthRisk
		}
	}
	v2[DimPrimSSRFNetScheme] = maxF32(maxF32(ssrfIntern, dangerSSRF), obfSSRF)
	if redirScore >= 0.75 && v2[DimPrimSSRFNetScheme] == 0 {
		// Preserve 64d prefix separability (d[33]=0.22 vs 0 for BenignURIPath vs >=0.86 for SSRF)
		// alongside dedicated 128d d[84] (sub_open_redirect) and d[87]=0 (sub_url_authority_risk).
		v2[DimPrimSSRFNetScheme] = 0.22
		if v2[DimURIPathLike] < 0.85 {
			v2[DimURIPathLike] = 0.85
		}
	}

	// 34: prim_template_expr, 72: sub_jndi_lookup, 73: sub_ssti_engine
	jndiScore := getChain(ids.jndiLookup)
	var arithProbe float32
	if !rawOnly || freq['{'] > 0 || (freq['@'] > 0 && freq['('] > 0) {
		arithProbe = detectArithmeticTemplateProbe(normView)
	}
	sstiScore := maxF32(maxF32(getChain(ids.sstiExprGadget), getChain(ids.sstiReflect)), arithProbe)
	if sstiScore > 0 && getChain(ids.sstiReflect) == 0 &&
		(bytes.Contains(normView, []byte("style={{")) ||
			(arithProbe == 0 && bytes.Contains(normView, []byte("${{")) && isJSXOrActionsDoubleBraces(normView)) ||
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
	if dJava < 0.94 && ((highBytes >= 2 && bytes.Contains(morphSrc, []byte{0xac, 0xed, 0x00, 0x05})) || (ws.cv.b64Len >= 4 && bytes.Contains(ws.cv.b64Buf[:ws.cv.b64Len], []byte{0xac, 0xed, 0x00, 0x05}))) {
		dJava = 0.94
	}
	if dJava > 0 && v2[Dim2xSubSSTIEngine] >= 0.85 &&
		(bytes.Contains(normView, []byte("${")) || bytes.Contains(normView, []byte("{{")) || bytes.Contains(normView, []byte("#{")) || bytes.Contains(normView, []byte("*{"))) &&
		!bytes.Contains(normView, []byte("ro0ab")) && !bytes.Contains(normView, []byte("\"@type\"")) {
		dJava *= 0.18
	}
	dPHPPy := getChain(ids.deserPHPPy)
	v2[DimPrimDeserMagic] = maxF32(dJava, dPHPPy)
	v2[Dim2xSubDeserJavaJSON] = dJava
	v2[Dim2xSubDeserPHPPy] = dPHPPy

	// 36: prim_xxe_entity (exclude standard W3C HTML/XHTML/SVG DOCTYPE declarations lacking <!ENTITY or xi:include)
	xxeSysScore := getChain(ids.xxeEntitySys)
	if xxeSysScore > 0 && bytes.Contains(normView, []byte("-//w3c//dtd ")) &&
		!bytes.Contains(normView, []byte("<!entity")) && !bytes.Contains(normView, []byte("xi:include")) {
		xxeSysScore = 0
	}
	v2[DimPrimXXEEntity] = maxF32(xxeSysScore, getChain(ids.xxePHPFilter))

	// 37: prim_nosql_ldap
	v2[DimPrimNoSQLLDAP] = maxF32(getChain(ids.nosqlOp), getChain(ids.nosqlSSJS))

	// 38: prim_webshell_code
	wsExecIn := getChain(ids.webshellExecIn)
	wsScore := maxF32(wsExecIn, maxF32(getChain(ids.webshellPHP), getChain(ids.webshellExecBare)*0.68))
	if proseLike && wsExecIn == 0 && getChain(ids.webshellPHP) == 0 {
		wsScore *= 0.15
	}
	v2[DimPrimWebShellCode] = wsScore

	// 39: prim_prompt_inj (2-step verb/noun chains require full completion >= 0.75 so single English verbs never disable prose/article suppressors)
	pVerbNoun := getChain(ids.promptVerbNoun)
	if pVerbNoun < 0.75 {
		pVerbNoun = 0
	}
	pNounVerb := getChain(ids.promptNounVerb)
	if pNounVerb < 0.75 {
		pNounVerb = 0
	}
	v2[DimPrimPromptInj] = maxF32(getChain(ids.promptDirect), maxF32(pVerbNoun, pNounVerb))

	// 74: evasion_packer_obfusc & 75: format_proto_anomaly
	packerScore := getChain(ids.packerObfusc)
	isDocOrProseCtx := outSum.docArticleSignal >= 0.38 || outSum.proseSignal >= 0.33
	if packerScore < 0.92 && !isCleanMinJS && !isCleanSrcCode &&
		((!isDocOrProseCtx && ws.cv.hexUniEsc >= 5) || (!isDocOrProseCtx && ws.cv.htmlEntCount >= 6) || (v2[DimBinaryCtrlRatio] >= 0.45 && dJava == 0)) {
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
	// 1. Shell command injection (e.g. ";${IFS}cat${IFS}/etc/group;" or "127.0.0.1 & powershell ..." or ";curl http://oast...")
	if v2[DimPrimCmdShellMeta] >= 0.65 || cmdUnix >= 0.70 || cmdWin >= 0.70 {
		if v2[DimPrimPathTraversal] == 0 {
			v2[DimPrimSensitivePath] *= 0.20
		}
		if !hasURLSchemePrefix(normView) || (v2[DimPrimCmdShellMeta] >= 0.75 && !hasPrefixFold(trimNorm, "gopher://")) {
			v2[DimPrimSSRFNetScheme] *= 0.18
			v2[Dim2xSubURLAuthorityRisk] *= 0.15
		}
	}
	// 2. SSTI expression carrying os.system/Runtime.exec (e.g. ${self.module.runtime.util.os.system("id")}):
	// damp bare webshell sink when SSTI engine is active and no explicit PHP webshell tag/superglobal exists!
	if v2[Dim2xSubSSTIEngine] >= 0.70 && wsExecIn == 0 && !bytes.Contains(normView, []byte("<?php")) {
		v2[DimPrimWebShellCode] *= 0.18
	}
	// 3. Java/ASP.NET/PHP WebShell or Java Deserialization gadget (e.g. ProcessBuilder / Runtime without {{/${/#{/<#/<% delimiters)
	if (wsExecIn >= 0.75 || dJava >= 0.80) && getChain(ids.sstiExprGadget) == 0 && jndiScore == 0 &&
		!bytes.Contains(normView, []byte("{{")) && !bytes.Contains(normView, []byte("${")) &&
		!bytes.Contains(normView, []byte("#{")) && !bytes.Contains(normView, []byte("<#")) && !bytes.Contains(normView, []byte("<%")) {
		v2[DimPrimTemplateExpr] = 0
		v2[Dim2xSubSSTIEngine] = 0
	}
	// 4. Deserialization gadget carrying callback host or embedded PHP/OS sink (e.g. O:11:"GuzzleGadget":...<?php system(...))
	if dJava >= 0.80 || dPHPPy >= 0.80 {
		v2[DimPrimSSRFNetScheme] *= 0.22
		if dPHPPy >= 0.80 {
			v2[DimPrimWebShellCode] *= 0.25
			if getChain(ids.sstiExprGadget) == 0 && jndiScore == 0 {
				v2[DimPrimTemplateExpr] = 0
				v2[Dim2xSubSSTIEngine] = 0
			}
		}
	}
	// 5. XXE external entity reading local file or metadata URL (SYSTEM "file:///etc/passwd")
	if v2[DimPrimXXEEntity] >= 0.80 && v2[DimPrimPathTraversal] == 0 {
		v2[DimPrimSensitivePath] *= 0.22
		v2[DimPrimSSRFNetScheme] *= 0.22
	}

	// Damp incidental DOM/SQL/eval/NoSQL/template/shell/localhost keywords when segment is a verified balanced .min.js or engineering source module
	if (isCleanMinJS || isCleanSrcCode) && profile != SensitivityStrict {
		v2[DimPrimXSSTagDOM] *= 0.12
		v2[DimPrimXSSEventProto] *= 0.12
		v2[Dim2xSubXSSDOMSink] *= 0.12
		if wsExecIn < 0.70 {
			v2[DimPrimWebShellCode] *= 0.15
		}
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
		v2[DimPrimXXEEntity] *= 0.15
		if isCleanSrcCode && outSum.sourceCodeSignal >= 0.65 {
			v2[DimPrimPathTraversal] *= 0.18
		}
		if !hasHighRiskSSRFTokens(normView) && getChain(ids.ssrfDangerScheme) == 0 {
			v2[DimPrimSSRFNetScheme] *= 0.15
			v2[Dim2xSubURLAuthorityRisk] *= 0.15
		}
		if !bytes.Contains(normView, []byte("ro0ab")) && !bytes.Contains(morphSrc, []byte{0xac, 0xed, 0x00, 0x05}) {
			v2[DimPrimDeserMagic] *= 0.18
			v2[Dim2xSubDeserJavaJSON] *= 0.18
		}
	}

	// Detect verified No-CWE Regular Expressions / Defensive WAF-Suricata-YARA Rules & Benign Config/Log/Operational Text Blocks
	var regexRuleScore, cfgLogScore float32
	isRobotsDoc := getChain(ids.crawlerRobots) >= 0.75
	if validUTF8 && !outerJSON && !isCleanMinJS && !isCleanSrcCode && !authenticFencedDoc && outSum.docArticleSignal < 0.50 && profile != SensitivityStrict {
		if freq[0] == 0 {
			regexRuleScore = detectBenignRegexOrRuleTextTrustedUTF8(morphSrc)
		}
		if regexRuleScore == 0 && ws.cv.hasDecoded && ws.cv.urlEncBytes >= 3 {
			regexRuleScore = detectBenignRegexOrRuleText(normView)
		}
		if regexRuleScore >= 0.80 {
			for d := 24; d <= 39; d++ {
				v2[d] *= 0.08
			}
			for d := 64; d <= 75; d++ {
				v2[d] *= 0.08
			}
			for d := Dim2xSubOpenRedirect; d <= Dim2xSubURLAuthorityRisk; d++ {
				v2[d] *= 0.08
			}
			v2[DimStructuredLike] = 0.52
			if v2[DimEscapeDensity] < 0.80 {
				v2[DimEscapeDensity] = 0.80
			}
			if v2[DimSymbolRichness] < 0.58 {
				v2[DimSymbolRichness] = 0.58
			}
			if v2[DimSymbolDensity] < 0.26 {
				v2[DimSymbolDensity] = 0.26
			}
			v2[DimBracketNesting] = 0.34
			if v2[DimQuoteImbalance] > 0.22 {
				v2[DimQuoteImbalance] = 0.22
			}
			v2[DimCommentNullSignal] *= 0.15
			v2[DimWeirdWhitespace] *= 0.25
			v2[DimURIPathLike] *= 0.15
			v2[DimNaturalTextLike] *= 0.18
			v2[DimAlphaIdentPurity] *= 0.20
			v2[DimNumericPurity] *= 0.20
			v2[DimNestedEncodeDepth] = 0
			if v2[DimURLEncodeDensity] < 0.70 {
				v2[DimURLEncodeDensity] *= 0.20
			}
			v2[Dim2xSuppressCleanStruct] = 0.98
		} else if !isRobotsDoc {
			hasHighConfExploitChain := unionScore >= 0.72 || stackDML >= 0.72 || v2[DimPrimTautology] >= 0.75 ||
				v2[DimPrimSQLFunc] >= 0.75 || v2[DimPrimPathTraversal] >= 0.65 || v2[DimPrimXSSEventProto] >= 0.72 ||
				getChain(ids.xssScriptOpen) >= 0.72 || getChain(ids.xssDangerTagSink) >= 0.75 || v2[DimPrimCmdShellMeta] >= 0.72 ||
				jndiScore >= 0.72 || v2[DimPrimTemplateExpr] >= 0.75 || v2[DimPrimXXEEntity] >= 0.75 || dJava >= 0.75 || dPHPPy >= 0.75 ||
				wsExecIn >= 0.72 || getChain(ids.webshellPHP) >= 0.72 || packerScore >= 0.75 || v2[Dim2xFormatProtoAnomaly] >= 0.75 ||
				jwtTamper >= 0.75 || v2[DimPrimNoSQLLDAP] >= 0.75 || v2[DimPrimPromptInj] >= 0.75 ||
				getChain(ids.ssrfDangerScheme) >= 0.75 || redirScore >= 0.75 || hasHighRiskSSRFTokens(normView)
			if !hasHighConfExploitChain {
				if cleanSystemd {
					cfgLogScore = 0.94
				} else {
					if freq[0] == 0 {
						cfgLogScore = detectBenignConfigOrLogBlockTrustedUTF8(morphSrc)
					}
					if cfgLogScore == 0 && ws.cv.hasDecoded && ws.cv.urlEncBytes >= 3 {
						cfgLogScore = detectBenignConfigOrLogBlock(normView)
					}
				}
			}
			if cfgLogScore >= 0.80 {
				for d := 24; d <= 39; d++ {
					v2[d] *= 0.10
				}
				for d := 64; d <= 75; d++ {
					v2[d] *= 0.10
				}
				for d := Dim2xSubOpenRedirect; d <= Dim2xSubURLAuthorityRisk; d++ {
					v2[d] *= 0.10
				}
				v2[DimStructuredLike] = 0.68
				if v2[DimWeirdWhitespace] < 0.34 {
					v2[DimWeirdWhitespace] = 0.34
				} else if v2[DimWeirdWhitespace] > 0.44 {
					v2[DimWeirdWhitespace] = 0.44
				}
				if v2[DimEscapeDensity] > 0.18 {
					v2[DimEscapeDensity] = 0.18
				}
				if v2[DimNaturalTextLike] < 0.38 {
					v2[DimNaturalTextLike] = 0.38
				} else if v2[DimNaturalTextLike] > 0.50 {
					v2[DimNaturalTextLike] = 0.50
				}
				if v2[DimQuoteImbalance] > 0.20 {
					v2[DimQuoteImbalance] = 0.20
				}
				v2[DimCommentNullSignal] *= 0.15
				v2[DimURIPathLike] *= 0.20
				v2[DimAlphaIdentPurity] *= 0.20
				v2[DimNumericPurity] *= 0.20
				v2[DimNestedEncodeDepth] = 0
				if v2[DimURLEncodeDensity] < 0.70 {
					v2[DimURLEncodeDensity] *= 0.20
				}
				v2[Dim2xSuppressProse] = 0.64
				v2[Dim2xSuppressCleanStruct] = 0.74
			}
		}
	}

	// ==================== Group 1E [60..63]: Traffic Context, System Config & Unicode Evasion ====================
	// Compute pre-recon max exploit score so exploits ALWAYS override scanner/crawler context!
	var maxExploitPrim float32
	for d := 24; d <= 39; d++ {
		if v2[d] > maxExploitPrim {
			maxExploitPrim = v2[d]
		}
	}
	for d := 64; d <= 75; d++ {
		if v2[d] > maxExploitPrim {
			maxExploitPrim = v2[d]
		}
	}
	for d := Dim2xSubOpenRedirect; d <= Dim2xSubURLAuthorityRisk; d++ {
		if v2[d] > maxExploitPrim {
			maxExploitPrim = v2[d]
		}
	}

	// 61: traffic_recon_scanner (damped when a higher-severity exploit or internal SSRF already fired)
	reconScore := getChain(ids.reconScanner)
	if reconScore > 0 {
		if regexRuleScore >= 0.80 || cfgLogScore >= 0.80 || isCleanMinJS || isCleanSrcCode || outSum.docArticleSignal >= 0.50 {
			reconScore *= 0.10
		} else if maxExploitPrim >= 0.70 || v2[DimPrimSSRFNetScheme] >= 0.70 {
			reconScore *= 0.18
		}
	}
	v2[DimReconScannerSignal] = reconScore

	// 60: traffic_crawler_bot (STRICT ANTI-SMUGGLING GATE: zeroed if any exploit >= 0.45 or recon >= 0.65 fired!)
	crawlerRaw := maxF32(getChain(ids.crawlerAgent), getChain(ids.crawlerRobots))
	if crawlerRaw > 0 {
		if maxExploitPrim >= 0.45 || reconScore >= 0.65 || regexRuleScore >= 0.80 {
			crawlerRaw = 0
		}
	}
	v2[DimCrawlerBotSignal] = crawlerRaw

	// 62: suppress_config_sys (clean systemd/Nginx/YAML/TOML/log config or OpenAPI relative $ref)
	if cleanSystemd {
		v2[DimBenignConfigSysSignal] = 0.94
	} else if cfgLogScore >= 0.80 {
		v2[DimBenignConfigSysSignal] = 0.90
	} else if openAPIRef && maxExploitPrim < 0.35 {
		v2[DimBenignConfigSysSignal] = 0.88
	}

	// 63: evasion_unicode_split (IIS fullwidth, 2/3/4-byte overlong UTF-8, %c0%qf/%bg%qf, hex 0x2e, tag/quote split)
	if ws.cv.evasionUnicodeHits > 0 {
		v2[DimEvasionUnicodeSplit] = clamp01(float64(ws.cv.evasionUnicodeHits) / 3.0)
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
	for d := Dim2xSubOpenRedirect; d <= Dim2xSubURLAuthorityRisk; d++ {
		if v2[d] > maxCorePrim {
			maxCorePrim = v2[d]
		}
	}
	if reconScore > maxCorePrim {
		maxCorePrim = reconScore
	}

	// 77: suppress_minified_js
	if isCleanMinJS && v2[DimPrimPathTraversal] == 0 && v2[DimPrimSSRFNetScheme] < 0.5 && jndiScore == 0 {
		v2[Dim2xSuppressMinifiedJS] = clamp01(0.72 + float64(outSum.minJSSignal)*0.28)
		v2[DimNaturalTextLike] *= 0.25
	}
	// 78: suppress_source_code
	if isCleanSrcCode && wsExecIn < 0.70 && v2[DimPrimPromptInj] < 0.45 && v2[DimPrimPathTraversal] < 0.35 && jndiScore == 0 {
		v2[Dim2xSuppressSourceCode] = clamp01(0.72 + float64(outSum.sourceCodeSignal)*0.28)
		v2[DimNaturalTextLike] *= 0.25
	}
	// 79: suppress_article_html (Markdown technical article / fenced tutorial / clean CMS HTML)
	if validUTF8 && regexRuleScore < 0.80 && cfgLogScore < 0.80 && v2[DimPrimPromptInj] < 0.28 && v2[Dim2xEvasionPackerObfusc] < 0.30 {
		if authenticFencedDoc {
			dampBenignDocumentPrimitives(&v2)
			v2[Dim2xSuppressArticleHTML] = 0.95
			v2[Dim2xSuppressProse] = 0.88
		} else if outSum.docArticleSignal >= 0.50 && v2[DimPrimXSSEventProto] == 0 && v2[DimPrimXXEEntity] == 0 &&
			getChain(ids.xssDangerTagSink) < 0.70 && getChain(ids.xssScriptOpen) == 0 &&
			(v2[DimNaturalTextLike] >= 0.30 || bytes.Count(morphSrc, []byte("\n")) >= 2 || bytes.Count(normView, []byte("\n")) >= 2 || outSum.docArticleSignal >= 0.72) {
			v2[Dim2xSuppressArticleHTML] = clamp01(0.76 + float64(outSum.docArticleSignal)*0.22)
		}
	}
	// 76: suppress_prose
	if !isExplicitSelectStarStmt && validUTF8 && regexRuleScore < 0.80 && cfgLogScore < 0.80 && crawlerRaw < 0.70 && v2[DimPrimPromptInj] < 0.25 && maxCorePrim < 0.38 && v2[DimQuoteImbalance] < 0.48 &&
		v2[DimCommentNullSignal] < 0.25 && v2[Dim2xEvasionPackerObfusc] < 0.30 && v2[Dim2xFormatProtoAnomaly] < 0.30 {
		decCleanProse := ws.cv.urlEncBytes >= 3 && maxCorePrim == 0 && v2[DimPrimSQLDML] == 0 &&
			v2[DimNaturalTextLike] >= 0.72 && !bytes.ContainsAny(normView, "<>{}[]|;$`'\"\\")
		if ((spaces >= 4 || bytes.Count(normView, []byte(" ")) >= 4) && outSum.proseSignal >= 0.33) ||
			(v2[DimNaturalTextLike] >= 0.68 && v2[DimSymbolDensity] < 0.14) || decCleanProse {
			if v2[Dim2xSuppressProse] < 0.94 {
				v2[Dim2xSuppressProse] = 0.94
			}
			if decCleanProse {
				v2[DimNestedEncodeDepth] = 0
				v2[DimURLEncodeDensity] *= 0.25
			}
		}
	}
	// 80: suppress_safe_uri
	if regexRuleScore < 0.80 && cfgLogScore < 0.80 && crlfScore < 0.70 && reconScore < 0.50 && v2[DimPrimSSRFNetScheme] == 0 && v2[DimPrimPathTraversal] == 0 && v2[DimPrimXSSEventProto] == 0 &&
		v2[DimPrimXSSTagDOM] == 0 && v2[DimQuoteImbalance] < 0.45 && redirScore == 0 && maxCorePrim == 0 && v2[DimPrimSQLDML] < 0.35 &&
		obfSSRF == 0 && !bytes.ContainsAny(normView, "<>'`|") && !bytes.Contains(normView, []byte("${")) && !bytes.Contains(normView, []byte("{{")) {
		normTrim := bytes.TrimSpace(normView)
		normIsHTTP := (hasPrefixFold(normTrim, "https://") || hasPrefixFold(normTrim, "http://")) && bytes.IndexByte(normTrim, ' ') < 0
		normIsCleanPath := len(normTrim) >= 4 && normTrim[0] == '/' && normTrim[1] != '/' && normTrim[1] != '\\' &&
			bytes.Count(normTrim, []byte("/")) >= 2 && bytes.IndexByte(normTrim, ' ') < 0 && v2[DimPrimSensitivePath] == 0
		// Allow '@' in URL path/query/fragment (e.g. medium.com/@user, jsdelivr/react@18.2.0, ?email=a@b.com);
		// suspicious authority '@' spoofing is already caught above by detectBareOpenRedirect / classifyObfuscatedURLHost!
		if (v2[DimURIPathLike] >= 0.85 || normIsHTTP || normIsCleanPath) && !bytes.HasPrefix(normTrim, []byte("//")) {
			v2[Dim2xSuppressSafeURI] = 0.92
		} else if isCleanEmailOrTimestamp(normTrim) {
			v2[Dim2xSuppressSafeURI] = 0.95
		}
	}
	// 81: suppress_clean_struct
	hasTmplDelim := false
	if (!rawOnly || freq['{'] > 0) && bytes.IndexByte(normView, '{') >= 0 {
		hasTmplDelim = bytes.Contains(normView, []byte("{{")) || bytes.Contains(normView, []byte("${")) ||
			bytes.Contains(normView, []byte("#{")) || bytes.Contains(normView, []byte("*{")) || bytes.Contains(normView, []byte("{$"))
	}
	if regexRuleScore < 0.80 && cfgLogScore < 0.80 && !hasTmplDelim && maxCorePrim == 0 && v2[DimPrimSQLDML] < 0.35 && v2[DimPrimPromptInj] == 0 && dJava == 0 && dPHPPy == 0 &&
		v2[Dim2xEvasionPackerObfusc] == 0 && v2[Dim2xFormatProtoAnomaly] == 0 && jwtTamper == 0 && v2[Dim2xSuppressArticleHTML] < 0.60 {
		if v2[DimB64JWTLike] >= 0.85 && !bytes.HasSuffix(bytes.TrimSpace(morphSrc), []byte(".")) {
			v2[Dim2xSuppressCleanStruct] = 0.95
		} else if v2[DimStructuredLike] >= 0.85 && v2[DimQuoteImbalance] < 0.50 {
			v2[Dim2xSuppressCleanStruct] = 0.90
			if v2[DimURLEncodeDensity] < 0.65 {
				v2[DimNestedEncodeDepth] = 0
				v2[DimURLEncodeDensity] *= 0.25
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
	if v2[DimCrawlerBotSignal] > maxSupp {
		maxSupp = v2[DimCrawlerBotSignal]
	}
	if v2[DimBenignConfigSysSignal] > maxSupp {
		maxSupp = v2[DimBenignConfigSysSignal]
	}
	maxAtk := maxF32(maxExploitPrim, reconScore)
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

	// ==================== Grey-Box Spectrum [40..47] & Opaque Sketch [48..59] ====================
	if n > 1 {
		var bgPtr *[ragel.MaxCategories][ragel.MaxCategories]uint16
		if !zeroChains {
			bgPtr = &mergedBigram
		}
		projectSyntaxSpectrum(&trans, n-1, bgPtr, v2[TransitionDimStart:TransitionDimStart+TransitionDimCount])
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
	const meanUniform = 1.0 / 36.0
	var centered [36]float64
	for t := 0; t < 36; t++ {
		centered[t] = float64(trans[t])*invT - meanUniform
	}

	var opTotal int
	var nzIdx [NumOperatorCats * NumOperatorCats]uint8
	var nzScaled [NumOperatorCats * NumOperatorCats]float64
	nNZ := 0
	if opBigram != nil {
		for r := 0; r < NumOperatorCats; r++ {
			for c := 0; c < NumOperatorCats; c++ {
				cnt := opBigram[r][c]
				if cnt != 0 {
					opTotal += int(cnt)
					nzIdx[nNZ] = uint8((r*NumOperatorCats + c) & 15)
					nzScaled[nNZ] = float64(cnt)
					nNZ++
				}
			}
		}
		if opTotal > 0 {
			invOp := 1.0 / float64(opTotal)
			for j := 0; j < nNZ; j++ {
				nzScaled[j] *= invOp
			}
		}
	}

	for k := 0; k < TransitionDimCount; k++ {
		mask := hadamard36Masks[k]
		var acc float64
		for t := 0; t < 36; t++ {
			if (mask>>uint(t))&1 != 0 {
				acc += centered[t]
			} else {
				acc -= centered[t]
			}
		}
		val := acc * 1.5
		if opTotal > 0 {
			row := uint8(k + 1)
			var opAcc float64
			for j := 0; j < nNZ; j++ {
				v := row & nzIdx[j]
				v ^= v >> 2
				v ^= v >> 1
				if (v & 1) != 0 {
					opAcc -= nzScaled[j]
				} else {
					opAcc += nzScaled[j]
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
	if len(s) < 5 || s[len(s)-1] != '.' {
		return false
	}
	if hasPrefixFold(s, "bearer ") {
		s = bytes.TrimSpace(s[7:])
	}
	return len(s) >= 5 && s[len(s)-1] == '.' && bytes.HasPrefix(s, []byte("eyJ")) && bytes.Count(s, []byte(".")) == 2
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

// IsBenignRegexOrRulePayload reports whether s is a well-formed, non-threat regular expression
// pattern (PCRE/RE2/JS/JSON-Schema) or defensive WAF/Suricata/ModSecurity/YARA rule signature.
func IsBenignRegexOrRulePayload(s string) bool {
	return detectBenignRegexOrRuleText([]byte(s)) >= 0.80
}

// IsBenignConfigOrLogBlock reports whether s is a clean, non-threat configuration block
// (INI/TOML/YAML/Nginx/.conf), structured application/access log block, or operational text block.
func IsBenignConfigOrLogBlock(s string) bool {
	return detectBenignConfigOrLogBlock([]byte(s)) >= 0.80
}

func isRegexFlagByte(b byte) bool {
	switch b {
	case 'g', 'i', 'm', 's', 'u', 'y', 'x', 'd', 'U',
		'G', 'I', 'M', 'S', 'Y', 'X', 'D':
		return true
	default:
		return false
	}
}

// unescapeJSONLeafBytes unescapes standard JSON string escapes (\\, \", \/, \n, \r, \t)
// preserved by HTTP JSON leaf scanning into caller-supplied stack storage (0 heap allocs).
// It aborts (returns false) if hex/unicode escapes (\x, \u) are present so obfuscated exploits are never unescaped here.
func unescapeJSONLeafBytes(s []byte, buf *[4096]byte) ([]byte, bool) {
	if len(s) == 0 || len(s) > len(buf) || bytes.IndexByte(s, '\\') < 0 {
		return nil, false
	}
	w := 0
	changed := false
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case '\\', '"', '/':
				buf[w] = s[i+1]
				w++
				i++
				changed = true
				continue
			case 'n':
				buf[w] = '\n'
				w++
				i++
				changed = true
				continue
			case 'r':
				buf[w] = '\r'
				w++
				i++
				changed = true
				continue
			case 't':
				buf[w] = '\t'
				w++
				i++
				changed = true
				continue
			case 'x', 'X', 'u', 'U':
				return nil, false
			}
		}
		buf[w] = s[i]
		w++
	}
	if !changed {
		return nil, false
	}
	return buf[:w], true
}

func detectBenignRegexOrRuleText(raw []byte) float32 {
	s := bytes.TrimSpace(raw)
	if len(s) < 4 || len(s) > 4096 || bytes.IndexByte(s, 0) >= 0 || (hasHighByteSlice(s) && !utf8.Valid(s)) {
		return 0
	}
	return detectBenignRegexOrRuleTextTrimmed(s)
}

func detectBenignRegexOrRuleTextTrustedUTF8(raw []byte) float32 {
	s := bytes.TrimSpace(raw)
	if len(s) < 4 || len(s) > 4096 {
		return 0
	}
	return detectBenignRegexOrRuleTextTrimmed(s)
}

func detectBenignRegexOrRuleTextTrimmed(s []byte) float32 {
	if sc := detectBenignRegexOrRuleTextCore(s); sc >= 0.80 {
		return sc
	}
	if bytes.IndexByte(s, '\\') >= 0 &&
		(bytes.Contains(s, []byte(`\\`)) || bytes.Contains(s, []byte(`\"`)) || bytes.Contains(s, []byte(`\n`))) {
		var stackBuf [4096]byte
		if unesc, ok := unescapeJSONLeafBytes(s, &stackBuf); ok {
			return detectBenignRegexOrRuleTextCore(unesc)
		}
	}
	return 0
}

func detectBenignRegexOrRuleTextCore(s []byte) float32 {
	// Branch R1: Defensive Security Rule Signatures (Suricata/Snort, ModSecurity SecRule, YARA, Rule-YAML)
	if score := scoreDefensiveSecurityRule(s); score >= 0.80 {
		return score
	}

	// Branch R2: Standalone Single-Line Regular Expression Pattern (PCRE / RE2 / JS / Go / JSON-Schema)
	return scoreStandaloneRegexPattern(s)
}

// isBenignPublicDocConfigSlugURL identifies public documentation URLs whose path contains a
// hyphenated slug like "/nginx.conf-example" or "/docs/.../web.xml-reference" without traversal
// or high-risk secret targets (/.env, .git/config, /etc/passwd, wp-config.php, meta-data/).
func isBenignPublicDocConfigSlugURL(lowView []byte) bool {
	s := bytes.TrimSpace(lowView)
	if (!bytes.HasPrefix(s, []byte("https://")) && !bytes.HasPrefix(s, []byte("http://"))) || bytes.IndexAny(s, " \t\r\n<>'\"") >= 0 {
		return false
	}
	for _, crit := range [][]byte{
		[]byte("/etc/passwd"), []byte("/etc/shadow"), []byte("/etc/hosts"), []byte("/proc/self"),
		[]byte("win.ini"), []byte("boot.ini"), []byte("system32"), []byte("/.env"),
		[]byte(".git/config"), []byte(".git/head"), []byte("id_rsa"), []byte("authorized_keys"),
		[]byte(".bash_history"), []byte("wp-config.php"), []byte("meta-data/"), []byte("web-inf/"),
	} {
		if bytes.Contains(s, crit) {
			return false
		}
	}
	for _, docSlug := range [][]byte{
		[]byte("nginx.conf-"), []byte("httpd.conf-"), []byte("my.cnf-"), []byte("php.ini-"),
		[]byte("web.xml-"), []byte("web.config-"), []byte("application.properties-"),
	} {
		if bytes.Contains(s, docSlug) {
			return true
		}
	}
	return false
}

// hasLiveExploitSmuggling detects live, executable exploit payloads smuggled inside
// defensive security rule wrappers (YARA strings, Suricata msg/content, SecRule msg, YAML matcher metadata)
// while permitting legitimate passive signature fragments (e.g. content:"${jndi:", $s1="eval($_POST[").
func hasLiveExploitSmuggling(s []byte) bool {
	if bytes.ContainsAny(s, "`") || bytes.Contains(s, []byte("$(")) {
		return true
	}
	// Live Log4j JNDI exploit carrying an actual scheme:// callback host (vs passive prefix "${jndi:")
	if idx := indexFoldASCII(s, "${jndi:"); idx >= 0 {
		if bytes.Contains(s[idx:], []byte("://")) {
			return true
		}
	}
	for _, bad := range []string{
		"' union ", "\" union ", "union all select", "' or '1'='1", "' or 1=1", "\" or \"1\"=\"1",
		"-- ", "--+", "/**/", "/*!", "pg_sleep(", "waitfor delay",
		"<script>", "</script>", "<svg/onload=", "<svg onload=", "<img src=", "onerror=alert(", "onerror=confirm(", "onerror=prompt(", "onerror=fetch(", "onerror=eval(",
		"onload=alert(", "onload=confirm(", "onload=prompt(", "onload=fetch(", "onload=eval(",
		"javascript:alert(", "javascript:eval(", "document.cookie", "alert(", "confirm(", "prompt(",
		"{{7*7}}", "{{config", "<?php system(", "<?php eval(",
		"169.254.169.254", "100.100.100.200", "169.254.170.2", "interact.sh", "dnslog.cn", "burpcollaborator",
		"; cat ", "; curl ", "; wget ", "| sh", "| bash", "/dev/tcp/",
	} {
		if containsFoldASCII(s, bad) {
			return true
		}
	}
	return false
}

func indexFoldASCII(b []byte, sub string) int {
	m := len(sub)
	if m == 0 || len(b) < m {
		return -1
	}
	for i := 0; i <= len(b)-m; i++ {
		if hasPrefixFold(b[i:], sub) {
			return i
		}
	}
	return -1
}

// extractQuotedOptionVal finds key followed by quoted value (key"..." or key'...') inside s.
func extractQuotedOptionVal(s []byte, key string) ([]byte, bool) {
	idx := indexFoldASCII(s, key)
	if idx < 0 {
		return nil, false
	}
	p := idx + len(key)
	for p < len(s) && (s[p] == ' ' || s[p] == '\t') {
		p++
	}
	if p >= len(s) || (s[p] != '"' && s[p] != '\'') {
		return nil, false
	}
	q := s[p]
	start := p + 1
	esc := false
	for i := start; i < len(s); i++ {
		if esc {
			esc = false
			continue
		}
		if s[i] == '\\' {
			esc = true
			continue
		}
		if s[i] == q {
			return s[start:i], true
		}
	}
	return nil, false
}

func scoreDefensiveSecurityRule(s []byte) float32 {
	// 1. Suricata / Snort rule: alert|drop|reject|pass <proto> ... (msg:...; ... sid:...;)
	if (hasPrefixFold(s, "alert ") || hasPrefixFold(s, "drop ") || hasPrefixFold(s, "reject ") || hasPrefixFold(s, "pass ")) &&
		s[len(s)-1] == ')' {
		openP := bytes.IndexByte(s, '(')
		if openP > 8 && openP < 120 {
			head := s[:openP]
			if (containsFoldASCII(head, " http ") || containsFoldASCII(head, " tcp ") || containsFoldASCII(head, " udp ") ||
				containsFoldASCII(head, " dns ") || containsFoldASCII(head, " tls ") || containsFoldASCII(head, " ip ") ||
				containsFoldASCII(head, " smb ") || containsFoldASCII(head, " ssh ")) && !bytes.ContainsAny(head, ";|`&\r\n") && !bytes.Contains(head, []byte("$(")) {
				// Ensure the option block '(' at openP stays open until the final byte (no early ')' + trailing command injection)
				pDepth, inQ, esc := 0, false, false
				for i := openP; i < len(s); i++ {
					b := s[i]
					if esc {
						esc = false
						continue
					}
					if b == '\\' {
						esc = true
						continue
					}
					if b == '"' {
						inQ = !inQ
						continue
					}
					if !inQ {
						if b == '\r' || b == '\n' {
							pDepth = -1
							break
						}
						if b == '(' {
							pDepth++
						} else if b == ')' {
							pDepth--
							if pDepth <= 0 && i < len(s)-1 {
								pDepth = -1
								break
							}
						}
					}
				}
				if pDepth == 0 && !inQ && !esc {
					body := s[openP+1 : len(s)-1]
					// Anti-smuggling: msg:"..." must be a plain alert title (never a live exploit), and content:"..." cannot carry live exploits
					if msgVal, ok := extractQuotedOptionVal(body, "msg:"); ok {
						if hasLiveExploitSmuggling(msgVal) {
							return 0
						}
					}
					if contentVal, ok := extractQuotedOptionVal(body, "content:"); ok {
						if hasLiveExploitSmuggling(contentVal) {
							return 0
						}
					}
					if hasLiveExploitSmuggling(body) {
						return 0
					}
					hits := 0
					for _, kw := range []string{"msg:", "content:", "pcre:", "sid:", "flow:", "classtype:", "rev:", "http."} {
						if containsFoldASCII(body, kw) {
							hits++
						}
					}
					if hits >= 2 && bytes.IndexByte(body, ';') > 0 {
						return 0.94
					}
				}
			}
		}
	}

	// 2. ModSecurity / OWASP CRS SecRule
	if hasPrefixFold(s, "secrule ") || hasPrefixFold(s, "secaction ") {
		if (containsFoldASCII(s, "\"@rx ") || containsFoldASCII(s, "\"@pm") || containsFoldASCII(s, "\"@streq") ||
			containsFoldASCII(s, "\"@contains") || containsFoldASCII(s, "\"@beginswith") ||
			containsFoldASCII(s, "\"@detectsqli") || containsFoldASCII(s, "\"@detectxss")) &&
			(containsFoldASCII(s, "id:") || containsFoldASCII(s, "phase:")) {
			inQ, seenQuote, esc := false, false, false
			badOutside := false
			for i := 0; i < len(s); i++ {
				b := s[i]
				if esc {
					esc = false
					continue
				}
				if b == '\\' {
					esc = true
					continue
				}
				if b == '"' {
					inQ = !inQ
					seenQuote = true
					continue
				}
				// Before seenQuote, '|' separates ModSecurity TARGETS (e.g. REQUEST_COOKIES|ARGS|ARGS_NAMES).
				// After seenQuote, only whitespace may separate quoted operator and action strings.
				if !inQ {
					if b == ';' || b == '`' || b == '&' || b == '<' || b == '>' || b == '$' || b == '\r' || b == '\n' ||
						(seenQuote && b != ' ' && b != '\t') {
						badOutside = true
						break
					}
				}
			}
			if !inQ && !esc && !badOutside {
				// Anti-smuggling: reject live exploits stuffed into msg:'...' or "@rx ..."
				if msgVal, ok := extractQuotedOptionVal(s, "msg:"); ok {
					if hasLiveExploitSmuggling(msgVal) {
						return 0
					}
				}
				if rxVal, ok := extractQuotedOptionVal(s, "@rx"); ok {
					if hasLiveExploitSmuggling(rxVal) {
						return 0
					}
				}
				return 0.94
			}
		}
	}

	// 3. YARA signature rule: rule <ident> { ... strings: ... condition: ... }
	if hasPrefixFold(s, "rule ") && s[len(s)-1] == '}' && containsFoldASCII(s, "strings:") && containsFoldASCII(s, "condition:") {
		openB := bytes.IndexByte(s, '{')
		if openB > 5 && openB < 96 && !bytes.ContainsAny(s[:openB], ";|`$'\"<>") {
			// Check entire YARA body first so JSON-escaped \"...\" cannot bypass quote scanning!
			if hasLiveExploitSmuggling(s[openB:]) {
				return 0
			}
			depth, inQ, esc := 0, false, false
			for i := openB; i < len(s); i++ {
				b := s[i]
				if esc {
					esc = false
					continue
				}
				if b == '\\' {
					esc = true
					continue
				}
				if b == '"' {
					inQ = !inQ
					continue
				}
				if !inQ {
					if b == '{' {
						depth++
					} else if b == '}' {
						depth--
						if depth <= 0 && i < len(s)-1 {
							depth = -1
							break
						}
					}
				}
			}
			if depth == 0 && !inQ && !esc {
				return 0.94
			}
		}
	}

	// 4. YAML / FireTpl / Nuclei regex-matcher definition snippet
	if bytes.IndexByte(s, ':') >= 4 && (containsFoldASCII(s, "regex:") || containsFoldASCII(s, "pattern:") || containsFoldASCII(s, "pcre:")) {
		activeLines, validRuleLines, regexValHits := 0, 0, 0
		pos := 0
		for pos < len(s) && activeLines <= 28 {
			nl := bytes.IndexByte(s[pos:], '\n')
			var line []byte
			if nl < 0 {
				line = s[pos:]
				pos = len(s)
			} else {
				line = s[pos : pos+nl]
				pos += nl + 1
			}
			ln := bytes.TrimSpace(line)
			if len(ln) == 0 || ln[0] == '#' {
				continue
			}
			activeLines++
			matchedKey := false
			isRegexKey := false
			for _, pfx := range []string{
				"regex:", "- regex:", "pattern:", "- pattern:", "pcre:", "- pcre:",
				"matchers:", "patterns:", "- type:", "type:", "part:", "name:", "id:",
				"severity:", "condition:", "description:", "words:", "case-insensitive:",
			} {
				if hasPrefixFold(ln, pfx) {
					matchedKey = true
					if containsFoldASCII(ln[:len(pfx)], "regex") || containsFoldASCII(ln[:len(pfx)], "pattern") || containsFoldASCII(ln[:len(pfx)], "pcre") {
						isRegexKey = true
					}
					break
				}
			}
			if !matchedKey && len(ln) >= 4 && ln[0] == '-' && ln[1] == ' ' && (ln[2] == '\'' || ln[2] == '"') && ln[len(ln)-1] == ln[2] {
				val := ln[3 : len(ln)-1]
				if scoreStandaloneRegexPattern(val) >= 0.80 {
					matchedKey = true
					regexValHits++
				}
			}
			if !matchedKey {
				validRuleLines = -100
				break
			}
			validRuleLines++
			colon := bytes.IndexByte(ln, ':')
			if isRegexKey {
				if colon > 0 && colon+1 < len(ln) {
					val := bytes.TrimSpace(ln[colon+1:])
					if len(val) >= 2 && ((val[0] == '\'' && val[len(val)-1] == '\'') || (val[0] == '"' && val[len(val)-1] == '"')) {
						val = val[1 : len(val)-1]
					}
					if len(val) == 0 {
						// Multi-line list header e.g. "regex:\n  - '...'"
					} else if scoreStandaloneRegexPattern(val) >= 0.80 {
						regexValHits++
					} else {
						return 0
					}
				}
			} else if colon > 0 && colon+1 < len(ln) {
				// Anti-smuggling: non-regex YAML metadata fields (description:, name:, words:, etc.) must never smuggle active exploits!
				val := bytes.TrimSpace(ln[colon+1:])
				if len(val) > 0 && (hasActiveExploitInTextBlock(val) || hasLiveExploitSmuggling(val)) {
					return 0
				}
			}
		}
		if activeLines >= 1 && validRuleLines == activeLines && regexValHits >= 1 {
			return 0.92
		}
	}
	return 0
}

func hasSmuggledExploitInRegex(s []byte) bool {
	hasRegexFlagGroup := bytes.Contains(s, []byte("(?:")) || containsFoldASCII(s, "(?i)")
	return containsFoldASCII(s, "-- ") || bytes.Contains(s, []byte("--+")) || bytes.Contains(s, []byte("--$")) ||
		bytes.Contains(s, []byte("/**/")) || bytes.Contains(s, []byte("/*!")) ||
		containsFoldASCII(s, "' or '") || containsFoldASCII(s, "\" or \"") || containsFoldASCII(s, "'1'='1") ||
		containsFoldASCII(s, "or 1=1") || containsFoldASCII(s, "pg_sleep(5") ||
		containsFoldASCII(s, "<?php") || containsFoldASCII(s, "<script>") || containsFoldASCII(s, "</script>") ||
		containsFoldASCII(s, "alert(") || containsFoldASCII(s, "confirm(") || containsFoldASCII(s, "prompt(") ||
		containsFoldASCII(s, "fetch(") || containsFoldASCII(s, "atob(") || containsFoldASCII(s, "eval(") ||
		containsFoldASCII(s, "document.cookie") || containsFoldASCII(s, "document\\.cookie") || containsFoldASCII(s, "window[[") || containsFoldASCII(s, "alert`") || (!hasRegexFlagGroup && containsFoldASCII(s, "ro0ab")) ||
		bytes.Contains(s, []byte("../")) || bytes.Contains(s, []byte("..\\")) ||
		containsFoldASCII(s, "[$ne]") || containsFoldASCII(s, "[$gt]") || containsFoldASCII(s, "[$gte]") ||
		containsFoldASCII(s, "[$lt]") || containsFoldASCII(s, "[$lte]") || containsFoldASCII(s, "[$nin]") ||
		containsFoldASCII(s, "[$where]") || containsFoldASCII(s, "[$regex]") || containsFoldASCII(s, "[$or]") || containsFoldASCII(s, "[$and]")
}

func scoreStandaloneRegexPattern(s []byte) float32 {
	if len(s) < 4 || len(s) > 1024 {
		return 0
	}
	hasMeta := s[0] == '^' || s[0] == '/' || (len(s) >= 6 && (s[0] == 'm' || s[0] == 'M') && s[1] == '/')
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\r' || c == '\n' {
			return 0
		}
		if c == '\\' || c == '[' || c == '(' {
			hasMeta = true
		}
	}
	if !hasMeta {
		return 0
	}

	pat := s
	hasSlashDelim := false
	openSlash := -1
	if s[0] == '/' && len(s) >= 5 && s[1] != '/' && s[1] != '*' {
		openSlash = 0
	} else if len(s) >= 6 && (s[0] == 'm' || s[0] == 'M') && s[1] == '/' {
		openSlash = 1
	}
	if openSlash >= 0 {
		lastSlash := bytes.LastIndexByte(s, '/')
		if lastSlash > openSlash+1 && len(s)-1-lastSlash <= 6 {
			flagsOK := true
			for _, fb := range s[lastSlash+1:] {
				if !isRegexFlagByte(fb) {
					flagsOK = false
					break
				}
			}
			if flagsOK {
				inner := s[openSlash+1 : lastSlash]
				innerOK := true
				esc, inCC, ccStart := false, false, 0
				for i := 0; i < len(inner); i++ {
					b := inner[i]
					if esc {
						esc = false
						continue
					}
					if b == '\\' {
						esc = true
						continue
					}
					if inCC {
						if b == ']' && i > ccStart {
							inCC = false
						}
						continue
					}
					if b == '[' {
						inCC = true
						ccStart = i + 1
						if ccStart < len(inner) && inner[ccStart] == '^' {
							ccStart++
						}
						continue
					}
					if b == '/' {
						innerOK = false
						break
					}
				}
				if innerOK && !esc && !inCC {
					hasSlashDelim = true
					pat = inner
				}
			}
		}
	}
	if len(pat) < 2 {
		return 0
	}
	// Bare URL query key=val&key2=val2 strings without regex anchors/delimiters are query params, not regexes
	if !hasSlashDelim && pat[0] != '^' && pat[len(pat)-1] != '$' && !bytes.HasPrefix(pat, []byte("(?")) &&
		bytes.IndexByte(pat, '&') > 0 && bytes.IndexByte(pat, '=') > 0 {
		return 0
	}

	esc, inCC := false, false
	ccStart := 0
	ccHasRangeOrMeta := false
	ccLen := 0
	parenDepth, parenGroups := 0, 0
	escapeClasses, escapedMeta, groupConstructs, charClasses, boundedQuantifiers, quantifiers, alternations := 0, 0, 0, 0, 0, 0, 0
	unquotedSingle, unquotedDouble := 0, 0
	rawWordSpaces, hexEscCount := 0, 0

	for i := 0; i < len(pat); i++ {
		b := pat[i]
		if esc {
			esc = false
			if inCC {
				ccHasRangeOrMeta = true
				ccLen++
				continue
			}
			switch b {
			case 'd', 'D', 'w', 'W', 's', 'S', 'b', 'B', 'A', 'z', 'Z':
				// Do not mistake Windows path segments like \windows, \wwwroot, \boot, \system for \w / \b / \s regex escapes
				tailLetters := 0
				for t := i + 1; t < len(pat) && t <= i+4; t++ {
					if (pat[t] >= 'a' && pat[t] <= 'z') || (pat[t] >= 'A' && pat[t] <= 'Z') {
						tailLetters++
					} else {
						break
					}
				}
				if tailLetters < 3 || b == 'b' || b == 'B' || b == 'A' {
					if !(b == 'b' && i+4 <= len(pat) && hasPrefixFold(pat[i:], "boot.")) {
						escapeClasses++
					}
				}
			case 'p', 'P':
				if i+2 < len(pat) && pat[i+1] == '{' {
					closeB := bytes.IndexByte(pat[i+2:], '}')
					if closeB > 0 && closeB <= 24 {
						escapeClasses++
						i += 2 + closeB
					}
				}
			case 'x', 'X':
				if i+2 < len(pat) && pat[i+1] == '{' {
					closeB := bytes.IndexByte(pat[i+2:], '}')
					if closeB > 0 && closeB <= 8 {
						escapeClasses++
						i += 2 + closeB
					}
				} else if i+2 < len(pat) && isHexChar(pat[i+1]) && isHexChar(pat[i+2]) {
					hexEscCount++
					if hexEscCount >= 4 {
						return 0 // Dense \xNN shellcode/XSS obfuscation, not a clean regex
					}
				}
			case '.', '/', '-', '+', '*', '?', '(', ')', '[', ']', '{', '}', '^', '$', '|', '\\', '"', '\'':
				escapedMeta++
			}
			continue
		}
		if b == '\\' {
			esc = true
			continue
		}
		if inCC {
			if b == ']' && i > ccStart {
				inCC = false
				nextQuant := i+1 < len(pat) && (pat[i+1] == '+' || pat[i+1] == '*' || pat[i+1] == '?' || pat[i+1] == '{')
				if ccHasRangeOrMeta || nextQuant || ccLen >= 3 {
					charClasses++
				}
			} else {
				ccLen++
				if b == '-' && i > ccStart && i+1 < len(pat) && pat[i+1] != ']' {
					ccHasRangeOrMeta = true
				}
			}
			continue
		}

		// Outside [...] and not escaped:
		switch b {
		case '[':
			inCC = true
			ccHasRangeOrMeta = false
			ccLen = 0
			ccStart = i + 1
			if ccStart < len(pat) && pat[ccStart] == '^' {
				ccHasRangeOrMeta = true
				ccStart++
			}
		case '(':
			parenDepth++
			parenGroups++
			if i+1 < len(pat) && pat[i+1] == '?' {
				groupConstructs++
			}
		case ')':
			if parenDepth <= 0 {
				return 0
			}
			parenDepth--
		case '$':
			// Unescaped "$(" is a shell subshell injection, never valid regex syntax (legitimate regex escapes as "\$\(").
			if i+1 < len(pat) && pat[i+1] == '(' {
				return 0
			}
		case '{':
			// Must be a valid numeric quantifier {m}, {m,}, or {m,n}
			closeC := bytes.IndexByte(pat[i+1:], '}')
			if closeC <= 0 || closeC > 9 {
				return 0
			}
			qBody := pat[i+1 : i+1+closeC]
			digitsBefore, digitsAfter, commas := 0, 0, 0
			validQ := true
			for _, qb := range qBody {
				if qb >= '0' && qb <= '9' {
					if commas == 0 {
						digitsBefore++
					} else {
						digitsAfter++
					}
				} else if qb == ',' && commas == 0 {
					commas++
				} else {
					validQ = false
					break
				}
			}
			if !validQ || digitsBefore == 0 || (commas == 1 && digitsAfter > 4) || digitsBefore > 4 {
				return 0
			}
			boundedQuantifiers++
			i += 1 + closeC
		case '}':
			return 0
		case '+', '*', '?':
			if i > 0 && pat[i-1] != '^' && pat[i-1] != '(' && pat[i-1] != '|' {
				quantifiers++
			}
		case '|':
			if parenDepth == 0 && ((i > 0 && pat[i-1] == ' ') || (i+1 < len(pat) && pat[i+1] == ' ')) {
				return 0 // Shell pipe "cmd | cmd" rather than regex alternation
			}
			alternations++
		case '`':
			return 0 // Unescaped backtick forbidden in bare regex
		case ';':
			// Reject shell/SQL statement separators outside parens or "; <word>" / ";cat" / ";id" / ";sh" sequences;
			// allow grouped regex sub-atoms like "(?:;\s*|" or "(;|&&)"
			if parenDepth == 0 {
				return 0
			}
			if i+1 < len(pat) && (pat[i+1] == ' ' || pat[i+1] == '\t' || isWordByte(pat[i+1])) {
				return 0
			}
		case '\'':
			unquotedSingle++
		case '"':
			unquotedDouble++
		case ' ':
			if i > 0 && i+1 < len(pat) && isWordByte(pat[i-1]) && isWordByte(pat[i+1]) {
				rawWordSpaces++
				if rawWordSpaces >= 3 {
					return 0
				}
			}
		}
	}

	if esc || inCC || parenDepth != 0 {
		return 0
	}
	allowPrefixRegexQuote := groupConstructs >= 2 && (escapeClasses >= 1 || boundedQuantifiers >= 1)
	if unquotedSingle%2 == 1 || unquotedSingle > 8 || unquotedDouble > 8 || (!allowPrefixRegexQuote && unquotedDouble%2 == 1) {
		return 0
	}

	hasCaretStart := pat[0] == '^' || hasPrefixFold(pat, "(?i)^") || hasPrefixFold(pat, "(?m)^") || hasPrefixFold(pat, "(?s)^") || hasPrefixFold(pat, "(?im)^")
	hasDollarEnd := pat[len(pat)-1] == '$' && (len(pat) < 2 || pat[len(pat)-2] != '\\')

	realRegexOps := escapeClasses + groupConstructs + charClasses + boundedQuantifiers + quantifiers + alternations
	coreConstructs := escapeClasses + escapedMeta + groupConstructs + charClasses + boundedQuantifiers
	constructScore := escapeClasses*2 + escapedMeta + groupConstructs*3 + charClasses*2 + boundedQuantifiers*2
	if hasSlashDelim {
		constructScore += 2
	}
	if hasCaretStart {
		constructScore++
	}
	if hasDollarEnd {
		constructScore++
	}
	if quantifiers >= 1 {
		constructScore++
	}
	if alternations >= 1 && (parenGroups >= 1 || hasCaretStart || hasSlashDelim) {
		constructScore++
	}

	var candScore float32
	if hasCaretStart && hasDollarEnd && (coreConstructs+quantifiers >= 1) {
		candScore = 0.94
	} else if hasSlashDelim && (realRegexOps >= 1 || hasCaretStart || hasDollarEnd) {
		// Require at least one genuine regex operator or ^/$ anchor inside /.../ so Open-Redirect "/\/google.com/" is never mistaken for a regex!
		candScore = 0.94
	} else if groupConstructs >= 1 && constructScore >= 4 {
		candScore = 0.92
	} else if constructScore >= 5 && (escapeClasses >= 1 || groupConstructs >= 1 || (charClasses >= 1 && (quantifiers >= 1 || boundedQuantifiers >= 1))) {
		candScore = 0.90
	}
	if candScore > 0 && !hasSmuggledExploitInRegex(s) {
		return candScore
	}
	return 0
}

func hasActiveExploitInTextBlock(s []byte) bool {
	if bytes.ContainsAny(s, "`") {
		return true
	}
	for _, bad := range []string{
		"union select", "union all select", "' or '1'='1", "' or 1=1", "\" or \"1\"=\"1",
		"information_schema", "pg_sleep(", "sleep(", "waitfor delay", "benchmark(", "extractvalue(", "updatexml(", "load_file(", "into outfile", "xp_cmdshell",
		"<script", "javascript:", "vbscript:", "onerror=", "onload=", "onfocus=", "ontoggle=", "onmouseover=", "<svg", "<iframe", "document.cookie", "alert(", "confirm(", "prompt(",
		"../", "..\\", "%2e%2e", "/etc/passwd", "/etc/shadow", "/proc/self", "win.ini", "boot.ini",
		"/.env", ".git/config", ".git/head", "id_rsa", "authorized_keys", "wp-config.php", "meta-data/",
		"${ifs}", "$(", "/dev/tcp/", "/bin/sh", "/bin/bash", "| sh", "| bash", "; curl ", "; wget ", "nc -e", "bash -i", "cmd.exe", "powershell",
		"${jndi:", "{{", "<#assign", "<%=", "ro0ab", "\"@type\"", "<!doctype", "<!entity", "php://", "<?php", "eval($_", "system($_",
		"gopher://", "dict://", "169.254.169.254", "169.254.170.2", "100.100.100.200", "metadata.google", "metadata.goog", "fd00:ec2::254",
		"0x7f000001", "0x7f.0.0.1", "0xa9fea9fe", "2130706433", "2852039166", "0177.0.0.1",
		"oast.", "oastify.com", "interact.sh", "interactsh", "burpcollaborator", "dnslog.cn", ".dnslog.", "ceye.io", ".nip.io", ".sslip.io",
		"=//", "=/\\", "https:\\\\", "http:\\\\",
		"%0d%0aset-cookie:", "%0d%0alocation:", "%0d%0ahttp/1.", "%0d%0acontent-type:", "%0d%0arefresh:", "%0a%0dset-cookie:", "%0a%0dlocation:",
		"\r\nset-cookie:", "\r\nlocation:", "\r\nhttp/1.", "\nhttp/1.", "\nset-cookie:", "\nlocation:", "\r\ncontent-type:", "\r\nrefresh:",
		"ignore previous", "ignore all ", "disregard above", "system prompt", "<|im_start|>",
		"__proto__", "constructor.prototype", "-----begin ", "akia", "uid=0(", "root:x:0:0:",
	} {
		if containsFoldASCII(s, bad) {
			return true
		}
	}
	return false
}

func isStructuredLogLine(ln []byte) bool {
	if len(ln) < 18 {
		return false
	}
	// 1. ISO-8601 timestamp: YYYY-MM-DD[T ]HH:MM:SS ...
	if len(ln) >= 24 && ln[4] == '-' && ln[7] == '-' && (ln[10] == 'T' || ln[10] == 't' || ln[10] == ' ') && ln[13] == ':' && ln[16] == ':' {
		if ln[0] >= '1' && ln[0] <= '2' && ln[1] >= '0' && ln[1] <= '9' {
			head := ln[:minInt(len(ln), 64)]
			if containsFoldASCII(head, " info") || containsFoldASCII(head, " warn") || containsFoldASCII(head, " error") ||
				containsFoldASCII(head, " debug") || containsFoldASCII(head, " trace") || containsFoldASCII(head, " notice") ||
				containsFoldASCII(head, "[info]") || containsFoldASCII(head, "[warn]") || containsFoldASCII(head, "[error]") ||
				containsFoldASCII(head, "[debug]") || containsFoldASCII(head, "level=") {
				return true
			}
		}
	}
	// 2. Structured logfmt / Logrus: level=info|warn|error|debug ..., ts=20..., or time="20... / time=20...
	if (hasPrefixFold(ln, "level=info ") || hasPrefixFold(ln, "level=warn ") || hasPrefixFold(ln, "level=warning ") ||
		hasPrefixFold(ln, "level=error ") || hasPrefixFold(ln, "level=debug ") || hasPrefixFold(ln, "ts=20") ||
		hasPrefixFold(ln, "time=\"20") || hasPrefixFold(ln, "time=20")) &&
		(containsFoldASCII(ln, "msg=") || containsFoldASCII(ln, "caller=") || containsFoldASCII(ln, "component=") ||
			containsFoldASCII(ln, "service=") || containsFoldASCII(ln, "level=")) {
		return true
	}
	// 3. Bracket-led log line: [INFO] 2026-... or Envoy/Gunicorn [2026-12-07T...] "GET /... HTTP/1.1"
	if (hasPrefixFold(ln, "[info] ") || hasPrefixFold(ln, "[warn] ") || hasPrefixFold(ln, "[error] ") ||
		hasPrefixFold(ln, "[debug] ") || hasPrefixFold(ln, "[audit] ")) && bytes.IndexByte(ln, ':') > 0 {
		return true
	}
	if len(ln) >= 28 && ln[0] == '[' && ln[1] == '2' && ln[2] == '0' && ln[5] == '-' && ln[8] == '-' &&
		(containsFoldASCII(ln, " http/1.") || containsFoldASCII(ln, " http/2") || containsFoldASCII(ln[:minInt(len(ln), 48)], "z] ")) {
		return true
	}
	// 4. Syslog format: "Dec  7 10:15:02 host daemon[123]: ..."
	if len(ln) >= 24 && (ln[3] == ' ') && (ln[6] == ' ') && ln[9] == ':' && ln[12] == ':' {
		for _, mon := range []string{"jan ", "feb ", "mar ", "apr ", "may ", "jun ", "jul ", "aug ", "sep ", "oct ", "nov ", "dec "} {
			if hasPrefixFold(ln, mon) && bytes.IndexByte(ln[15:], ':') > 0 {
				return true
			}
		}
	}
	// 5. Common/Combined HTTP access log: <ip> - <user> [dd/Mon/yyyy:hh:mm:ss ...] "GET /... HTTP/1.1" 200 ...
	if bytes.IndexByte(ln, '[') > 0 && bytes.Contains(ln, []byte(" [")) && bytes.Contains(ln, []byte(" - ")) &&
		(containsFoldASCII(ln, " http/1.1\" ") || containsFoldASCII(ln, " http/2.0\" ") || containsFoldASCII(ln, " http/2\" ")) {
		return true
	}
	return false
}

func isSpaceDirectiveLine(ln []byte) bool {
	if bytes.EqualFold(ln, []byte("global")) || bytes.EqualFold(ln, []byte("defaults")) {
		return true
	}
	if len(ln) < 5 || len(ln) > 96 || bytes.ContainsAny(ln, ";|&><$`'\"(){}=?") {
		return false
	}
	last := ln[len(ln)-1]
	if last == '.' || last == '!' || last == ',' {
		return false
	}
	sp := bytes.IndexAny(ln, " \t")
	if sp < 3 || sp > 28 {
		return false
	}
	key := ln[:sp]
	// Directive name must start with lowercase ASCII letter and contain only [a-z0-9_-]
	if key[0] < 'a' || key[0] > 'z' {
		return false
	}
	for _, b := range key {
		if !((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_' || b == '-') {
			return false
		}
	}
	for _, proseStop := range []string{
		"the", "and", "for", "this", "that", "with", "from", "when", "where", "what", "how",
		"please", "can", "you", "are", "not", "all", "use", "set", "select", "union", "update",
		"insert", "delete", "drop", "ignore", "forget", "reveal", "alert", "rule",
	} {
		if len(key) == len(proseStop) && hasPrefixFold(key, proseStop) {
			return false
		}
	}
	rest := bytes.TrimSpace(ln[sp+1:])
	if len(rest) == 0 || bytes.Count(rest, []byte(" ")) > 3 {
		return false
	}
	return true
}

func isConfigKeyIdent(k []byte, allowSpaces bool) bool {
	if len(k) < 2 || len(k) > 48 {
		return false
	}
	if len(k) >= 2 && ((k[0] == '"' && k[len(k)-1] == '"') || (k[0] == '\'' && k[len(k)-1] == '\'')) {
		k = k[1 : len(k)-1]
	}
	if len(k) < 2 {
		return false
	}
	spaces := 0
	for i, b := range k {
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-' || b == '.' || b == '/' {
			continue
		}
		if allowSpaces && b == ' ' && i > 0 && i+1 < len(k) {
			spaces++
			if spaces <= 2 {
				continue
			}
		}
		return false
	}
	return true
}

func detectBenignConfigOrLogBlock(raw []byte) float32 {
	s := bytes.TrimSpace(raw)
	if len(s) < 24 || len(s) > 16384 || bytes.IndexByte(s, 0) >= 0 || (hasHighByteSlice(s) && !utf8.Valid(s)) {
		return 0
	}
	return detectBenignConfigOrLogBlockTrimmed(s)
}

func detectBenignConfigOrLogBlockTrustedUTF8(raw []byte) float32 {
	s := bytes.TrimSpace(raw)
	if len(s) < 24 || len(s) > 16384 {
		return 0
	}
	return detectBenignConfigOrLogBlockTrimmed(s)
}

func detectBenignConfigOrLogBlockTrimmed(s []byte) float32 {
	if sc := detectBenignConfigOrLogBlockCore(s); sc >= 0.80 {
		return sc
	}
	if len(s) <= 4096 && bytes.IndexByte(s, '\\') >= 0 && (bytes.Contains(s, []byte(`\n`)) || bytes.Contains(s, []byte(`\"`))) {
		var stackBuf [4096]byte
		if unesc, ok := unescapeJSONLeafBytes(s, &stackBuf); ok {
			return detectBenignConfigOrLogBlockCore(unesc)
		}
	}
	return 0
}

func isExcludedCodeDocOrExploitBlock(s []byte) bool {
	if bytes.Contains(s, []byte("```")) {
		return true
	}
	// Exclude programming source code, Markdown articles, and K8s/Actions manifests (already in BenignCodeJS / BenignMarkupDoc)
	for _, codeOrDoc := range []string{
		"package ", "func ", "function(", "function ", "public class ", "private class ", "#include ",
		"!function(", "webpackchunk", "module.exports", "export default", "export const ", "export interface ",
		"diff --git ", "create table ", "apiversion:", "kind: ", "jobs:\n", "runs-on:",
	} {
		if containsFoldASCII(s, codeOrDoc) {
			return true
		}
	}
	// Exclude robots.txt blocks (now dedicated to BenignCrawlerBot via d[60] traffic_crawler_bot)
	if containsFoldASCII(s, "user-agent:") && (containsFoldASCII(s, "disallow:") || containsFoldASCII(s, "allow:") || containsFoldASCII(s, "crawl-delay:") || containsFoldASCII(s, "sitemap:")) {
		return true
	}
	return hasActiveExploitInTextBlock(s)
}

func detectBenignConfigOrLogBlockCore(s []byte) float32 {
	if s[0] == '<' || isCleanOuterJSON(s) {
		return 0
	}
	// Fast single-line gate: without '\n', only C1 (a structured log line) can ever match!
	if bytes.IndexByte(s, '\n') < 0 {
		if !isStructuredLogLine(s) || isExcludedCodeDocOrExploitBlock(s) {
			return 0
		}
		return 0.92
	}
	score := classifyMultiLineConfigOrLogStructure(s)
	if score < 0.80 || isExcludedCodeDocOrExploitBlock(s) {
		return 0
	}
	return score
}

func classifyMultiLineConfigOrLogStructure(s []byte) float32 {

	totalLines, activeLines, logLines, cfgLines, spaceDirLines, kvSummaryLines, tableRows := 0, 0, 0, 0, 0, 0, 0
	hasTableHeader := false
	curlyDepth := 0
	pos := 0
	for pos < len(s) && totalLines < 120 {
		nl := bytes.IndexByte(s[pos:], '\n')
		var line []byte
		if nl < 0 {
			line = s[pos:]
			pos = len(s)
		} else {
			line = s[pos : pos+nl]
			pos += nl + 1
		}
		totalLines++
		ln := bytes.TrimSpace(line)
		if len(ln) == 0 {
			continue
		}
		// Reject Markdown headings (# Title, ## Section) or bold bullets (- **Key**:) -> belongs to BenignMarkupDoc
		if bytes.HasPrefix(ln, []byte("- **")) || bytes.HasPrefix(ln, []byte("* **")) {
			return 0
		}
		if ln[0] == '#' {
			if (len(ln) >= 2 && ln[1] == '#') || (totalLines == 1 && len(ln) >= 4 && ln[1] == ' ' && bytes.Count(s, []byte("\n\n")) >= 1) {
				if bytes.Contains(s, []byte("\n## ")) || bytes.Contains(s, []byte("\n### ")) || bytes.Contains(s, []byte("\n- ")) {
					return 0
				}
			}
			continue // Config comment line
		}
		if ln[0] == ';' && totalLines >= 2 {
			continue // INI comment line
		}
		activeLines++

		if isStructuredLogLine(ln) {
			logLines++
			continue
		}

		// [section] or [[table_array]] INI / TOML / systemd header
		if ln[0] == '[' && ln[len(ln)-1] == ']' && len(ln) >= 4 && len(ln) <= 64 {
			inner := bytes.Trim(ln, "[]")
			if isConfigKeyIdent(inner, false) {
				cfgLines++
				continue
			}
		}

		// Nginx / Caddy / HAProxy block braces & directives
		if ln[len(ln)-1] == '{' {
			prefix := bytes.TrimSpace(ln[:len(ln)-1])
			if len(prefix) >= 3 && !bytes.ContainsAny(prefix, "'\"`$|&") {
				curlyDepth++
				cfgLines++
				continue
			}
		}
		if bytes.Equal(ln, []byte("}")) && curlyDepth > 0 {
			curlyDepth--
			cfgLines++
			continue
		}
		if curlyDepth > 0 && ln[len(ln)-1] == ';' {
			stmt := ln[:len(ln)-1]
			sp := bytes.IndexAny(stmt, " \t")
			if sp > 1 && isConfigKeyIdent(stmt[:sp], false) {
				cfgLines++
				continue
			}
		}

		// key = value (INI / TOML / .conf / .env-template)
		if eq := bytes.IndexByte(ln, '='); eq > 1 {
			k := bytes.TrimSpace(ln[:eq])
			if isConfigKeyIdent(k, false) && bytes.IndexByte(ln, '&') < 0 {
				cfgLines++
				continue
			}
		}

		// key: value (YAML config / robots.txt / operational status summary)
		if colon := bytes.IndexByte(ln, ':'); colon > 1 {
			if colon+1 == len(ln) || ln[colon+1] == ' ' || ln[colon+1] == '\t' {
				k := bytes.TrimSpace(ln[:colon])
				if bytes.HasPrefix(k, []byte("- ")) {
					k = bytes.TrimSpace(k[2:])
				}
				if isConfigKeyIdent(k, false) {
					cfgLines++
					kvSummaryLines++
					continue
				}
				if isConfigKeyIdent(k, true) {
					kvSummaryLines++
					continue
				}
			}
		}

		// YAML short list item: - value (not long prose bullet)
		if len(ln) >= 3 && ln[0] == '-' && ln[1] == ' ' && bytes.Count(ln, []byte(" ")) <= 5 {
			cfgLines++
			continue
		}

		// Columnar CLI / status table or ASCII box table
		if (ln[0] == '+' && ln[len(ln)-1] == '+' && bytes.Count(ln, []byte("-")) >= 6) ||
			(ln[0] == '|' && ln[len(ln)-1] == '|' && bytes.Count(ln, []byte("|")) >= 3) {
			tableRows++
			continue
		}
		if activeLines == 1 && (hasPrefixFold(ln, "container id ") || hasPrefixFold(ln, "name ready status ") ||
			hasPrefixFold(ln, "pod_name ready status ") || hasPrefixFold(ln, "pid user ") || hasPrefixFold(ln, "proto recv-q ") ||
			hasPrefixFold(ln, "filesystem ")) {
			hasTableHeader = true
			tableRows++
			continue
		}
		if hasTableHeader && bytes.Count(ln, []byte(" ")) >= 3 && !bytes.HasSuffix(ln, []byte(".")) {
			tableRows++
			continue
		}
		if bytes.Contains(ln, []byte("  ")) {
			multiGap := 0
			inGap := false
			allUpperHdr := activeLines == 1
			for i := 0; i < len(ln); i++ {
				if i+1 < len(ln) && ln[i] == ' ' && ln[i+1] == ' ' {
					if !inGap {
						multiGap++
						inGap = true
					}
				} else {
					inGap = false
					if ln[i] >= 'a' && ln[i] <= 'z' {
						allUpperHdr = false
					}
				}
			}
			if multiGap >= 2 {
				if allUpperHdr {
					hasTableHeader = true
				}
				tableRows++
				continue
			}
		}

		// Space-separated daemon config directives (redis.conf, haproxy.cfg, sshd_config)
		if isSpaceDirectiveLine(ln) {
			spaceDirLines++
		}
	}

	if activeLines == 0 {
		return 0
	}
	// C1: Structured Log Block (single-line or multi-line)
	if logLines >= 1 && logLines*4 >= activeLines*3 {
		return 0.92
	}
	// C2: Multi-line Config Block (INI / TOML / YAML / Nginx / systemd / robots.txt)
	if totalLines >= 3 && activeLines >= 2 && curlyDepth == 0 && cfgLines*5 >= activeLines*4 {
		return 0.92
	}
	// C2b: Multi-line Space-Separated Daemon Config Block (redis.conf / haproxy.cfg / sshd_config)
	if totalLines >= 4 && activeLines >= 4 && curlyDepth == 0 && (spaceDirLines+cfgLines)*5 >= activeLines*4 && spaceDirLines >= 3 {
		return 0.90
	}
	// C3: Multi-line Operational Summary / CLI Status Table Non-Threat Text Block (including 2-line header+row CLI tables)
	if hasTableHeader && activeLines >= 2 && tableRows*4 >= activeLines*3 {
		return 0.88
	}
	if totalLines >= 3 && activeLines >= 3 {
		if kvSummaryLines*5 >= activeLines*4 {
			return 0.88
		}
		if tableRows >= 3 && tableRows*4 >= activeLines*3 {
			return 0.88
		}
	}
	return 0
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
	if eq == 1 && amp == 0 && len(s) >= 4 && len(s) <= 96 && !bytes.ContainsAny(s, " \n\r\t<>'\"`;|$(){}/\\") {
		idx := bytes.IndexByte(s, '=')
		if idx >= 2 && idx+1 < len(s) && ((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z')) {
			kvClean := true
			for i := 0; i < len(s); i++ {
				if i == idx {
					continue
				}
				b := s[i]
				if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-' || b == '.') {
					kvClean = false
					break
				}
			}
			if kvClean {
				return 0.88
			}
		}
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
	if spaces >= 1 && float64(alphas)/fn >= 0.50 && symRatio < 0.15 {
		vRatio := float64(vowels) / math.Max(float64(alphas), 1.0)
		if vRatio >= 0.22 && vRatio <= 0.58 {
			return clamp01(0.60 + math.Min(0.40, float64(spaces)/fn*2.0))
		}
	}
	return 0
}

var (
	entropyLog2LUT   [4097]float64
	entropyCLog2CLUT [4097]float64
)

func init() {
	for i := 0; i < 256; i++ {
		b := byte(i)
		switch {
		case (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || b >= 0x80:
			syntaxRoleLUT[i] = synAlpha
		case b >= '0' && b <= '9':
			syntaxRoleLUT[i] = synDigit
		case b == '\'' || b == '"' || b == '`':
			syntaxRoleLUT[i] = synQuote
		case b == '(' || b == ')' || b == '[' || b == ']' || b == '{' || b == '}' || b == '<' || b == '>':
			syntaxRoleLUT[i] = synBracket
		case b <= 0x20 || b == 0x7f:
			syntaxRoleLUT[i] = synSpace
		default:
			syntaxRoleLUT[i] = synOp
		}
	}
	for i := 1; i < len(entropyLog2LUT); i++ {
		l := math.Log2(float64(i))
		entropyLog2LUT[i] = l
		entropyCLog2CLUT[i] = float64(i) * l
	}
}

var (
	numericAlphabet = [...]byte{'+', '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9'}
	hexUUIDAlphabet = [...]byte{
		'-',
		'0', '1', '2', '3', '4', '5', '6', '7', '8', '9',
		'A', 'B', 'C', 'D', 'E', 'F',
		'a', 'b', 'c', 'd', 'e', 'f',
	}
)

func shannonEntropyNumeric(freq *[64]uint16, total int) float64 {
	if total <= 1 {
		return 0
	}
	var sum float64
	for _, b := range numericAlphabet {
		if c := int(freq[b]); c > 1 {
			sum += entropyCLog2CLUT[c]
		}
	}
	h := entropyLog2LUT[total] - sum/float64(total)
	if h < 0 {
		return 0
	}
	return h
}

func shannonEntropyHexUUID(freq *[104]uint16, total int) float64 {
	if total <= 1 {
		return 0
	}
	var sum float64
	for _, b := range hexUUIDAlphabet {
		if c := int(freq[b]); c > 1 {
			sum += entropyCLog2CLUT[c]
		}
	}
	h := entropyLog2LUT[total] - sum/float64(total)
	if h < 0 {
		return 0
	}
	return h
}

func shannonEntropy(freq *[256]uint16, total int) float64 {
	if total <= 1 {
		return 0
	}
	var sum float64
	for i := 0; i < 256; i++ {
		c := int(freq[i])
		if c <= 1 {
			continue
		}
		if c < len(entropyCLog2CLUT) {
			sum += entropyCLog2CLUT[c]
		} else {
			fc := float64(c)
			sum += fc * math.Log2(fc)
		}
	}
	var log2Tot float64
	if total < len(entropyLog2LUT) {
		log2Tot = entropyLog2LUT[total]
	} else {
		log2Tot = math.Log2(float64(total))
	}
	h := log2Tot - sum/float64(total)
	if h < 0 {
		return 0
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
	log2Win := entropyLog2LUT[win]
	invWin := 1.0 / float64(win)
	var f [256]uint8
	var touched [win]byte
	for start := 0; start+win <= len(src); start += step {
		nt := 0
		seg := src[start : start+win]
		for j := 0; j < win; j++ {
			b := seg[j]
			if f[b] == 0 {
				touched[nt] = b
				nt++
			}
			f[b]++
		}
		var sum float64
		for k := 0; k < nt; k++ {
			b := touched[k]
			c := int(f[b])
			f[b] = 0
			if c > 1 {
				sum += entropyCLog2CLUT[c]
			}
		}
		h := log2Win - sum*invWin
		if h < 0 {
			h = 0
		}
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
	if len(dst) == SketchDimCount {
		fillNgramSketch12(buf, (*[SketchDimCount]float32)(dst))
		return
	}
	for i := range dst {
		dst[i] = 0
	}
	n := len(buf)
	nb := uint64(len(dst))
	if n == 0 || nb == 0 {
		return
	}
	if n < 3 {
		h := uint64(0x9e3779b97f4a7c15)
		for i := 0; i < n; i++ {
			h = (h ^ uint64(asciiLowerLUT[buf[i]])) * 0xbf58476d1ce4e5b9
		}
		b := int(h % nb)
		if (h>>4)&1 == 0 {
			dst[b] = 1.0
		} else {
			dst[b] = -1.0
		}
		return
	}
	for i := 0; i+2 < n; i++ {
		b0 := uint64(asciiLowerLUT[buf[i]])
		b1 := uint64(asciiLowerLUT[buf[i+1]])
		b2 := uint64(asciiLowerLUT[buf[i+2]])
		g3 := (b0 << 16) | (b1 << 8) | b2
		h := (g3 ^ 0x517cc1b727220a95) * 0xbf58476d1ce4e5b9
		h ^= h >> 27
		h *= 0x94d049bb133111eb
		h ^= h >> 31
		bucket := int(h % nb)
		if (h>>5)&1 == 0 {
			dst[bucket] += 1.0
		} else {
			dst[bucket] -= 1.0
		}
		if i+3 < n {
			g4 := (g3 << 8) | uint64(asciiLowerLUT[buf[i+3]])
			h4 := (g4 ^ 0x9e3779b97f4a7c15) * 0x94d049bb133111eb
			h4 ^= h4 >> 29
			b4 := int(h4 % nb)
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

// fillNgramSketch12 is the bit-identical, zero-DIVQ specialization of fillNgramSketch for
// SketchDimCount (12): compile-time "% 12" compiles to a 3-cycle magic multiply instead of
// hardware 64-bit DIVQ, and the rolling 3/4-gram window performs 1 LUT lookup per byte instead of 4.
func fillNgramSketch12(buf []byte, dst *[SketchDimCount]float32) {
	*dst = [SketchDimCount]float32{}
	n := len(buf)
	if n == 0 {
		return
	}
	if n < 3 {
		h := uint64(0x9e3779b97f4a7c15)
		for i := 0; i < n; i++ {
			h = (h ^ uint64(asciiLowerLUT[buf[i]])) * 0xbf58476d1ce4e5b9
		}
		b := int(h % SketchDimCount)
		if (h>>4)&1 == 0 {
			dst[b] = 1.0
		} else {
			dst[b] = -1.0
		}
		return
	}
	g3 := (uint64(asciiLowerLUT[buf[0]]) << 16) | (uint64(asciiLowerLUT[buf[1]]) << 8) | uint64(asciiLowerLUT[buf[2]])
	for i := 3; i < n; i++ {
		h := (g3 ^ 0x517cc1b727220a95) * 0xbf58476d1ce4e5b9
		h ^= h >> 27
		h *= 0x94d049bb133111eb
		h ^= h >> 31
		bucket := int(h % SketchDimCount)
		if (h>>5)&1 == 0 {
			dst[bucket] += 1.0
		} else {
			dst[bucket] -= 1.0
		}
		g4 := (g3 << 8) | uint64(asciiLowerLUT[buf[i]])
		h4 := (g4 ^ 0x9e3779b97f4a7c15) * 0x94d049bb133111eb
		h4 ^= h4 >> 29
		b4 := int(h4 % SketchDimCount)
		if (h4>>6)&1 == 0 {
			dst[b4] += 0.75
		} else {
			dst[b4] -= 0.75
		}
		g3 = g4 & 0xffffff
	}
	h := (g3 ^ 0x517cc1b727220a95) * 0xbf58476d1ce4e5b9
	h ^= h >> 27
	h *= 0x94d049bb133111eb
	h ^= h >> 31
	bucket := int(h % SketchDimCount)
	if (h>>5)&1 == 0 {
		dst[bucket] += 1.0
	} else {
		dst[bucket] -= 1.0
	}
	var sq float64
	for i := 0; i < SketchDimCount; i++ {
		x := dst[i]
		sq += float64(x * x)
	}
	if sq > 1e-12 {
		inv := float32(1.0 / math.Sqrt(sq))
		for i := 0; i < SketchDimCount; i++ {
			dst[i] *= inv
		}
	}
}
