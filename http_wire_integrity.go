package secvec

import (
	"bytes"
	"net/netip"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

var (
	routeOverrideProbePlan = mustBytePatternPlan(
		ragel.BytePattern{ID: 0, Text: ".."}, ragel.BytePattern{ID: 1, Text: "%2e", FoldASCII: true},
		ragel.BytePattern{ID: 2, Text: "%2f", FoldASCII: true}, ragel.BytePattern{ID: 3, Text: "%00"},
	)
	embeddedReqPrefixPlan = mustBytePatternPlan(
		ragel.BytePattern{ID: 0, Text: "PRI * HTTP/2.0"},
		ragel.BytePattern{ID: 1, Text: "GET "}, ragel.BytePattern{ID: 1, Text: "POST "},
		ragel.BytePattern{ID: 1, Text: "PUT "}, ragel.BytePattern{ID: 1, Text: "DELETE "},
		ragel.BytePattern{ID: 1, Text: "PATCH "}, ragel.BytePattern{ID: 1, Text: "HEAD "},
		ragel.BytePattern{ID: 1, Text: "OPTIONS "}, ragel.BytePattern{ID: 1, Text: "TRACE "},
		ragel.BytePattern{ID: 1, Text: "CONNECT "},
	)
	http1ProtoMarker = []byte(" HTTP/1.")
)

// HTTPSmugglingFlags identifies HTTP/1.x parser-differential desynchronization
// and request-smuggling observations independently of generic truncation.
type HTTPSmugglingFlags uint16

const (
	// HTTPSmuggleTEObfuscated marks non-canonical Transfer-Encoding syntax:
	// whitespace before colon, non-chunked/stacked codings, quoted or control-padded tokens,
	// or folded Transfer-Encoding lines that cause front/back parser disagreement.
	HTTPSmuggleTEObfuscated HTTPSmugglingFlags = 1 << iota
	// HTTPSmuggleCLConflict marks multiple Content-Length headers with distinct numeric
	// values, comma-joined lists, signed/non-decimal digits, or whitespace before colon.
	HTTPSmuggleCLConflict
	// HTTPSmuggleCLTEDesync marks simultaneous Content-Length and Transfer-Encoding
	// where the wire entity or chunk framing creates a boundary discrepancy.
	HTTPSmuggleCLTEDesync
	// HTTPSmuggleEmbeddedRequest marks a secondary HTTP request line discovered in
	// post-chunk surplus bytes, post-Content-Length surplus bytes, chunk extensions,
	// trailers, or a desynchronized CL/TE body.
	HTTPSmuggleEmbeddedRequest
	// HTTPSmuggleTrailerFraming marks forbidden framing, routing, or credential headers
	// smuggled inside HTTP chunk trailers.
	HTTPSmuggleTrailerFraming
	// HTTPSmuggleBareLF marks bare LF line delimiters mixed into framing-critical headers.
	HTTPSmuggleBareLF
)

// HTTPTrustHeaderFlags identifies spoofing, parser differential, and payload
// poisoning across proxy client-IP, RFC 7239 Forwarded, Host, and routing headers.
type HTTPTrustHeaderFlags uint16

const (
	// HTTPTrustObfuscatedIP marks non-canonical IP encodings in trust headers:
	// octal, hexadecimal, 32-bit decimal integers, 2/3-part BSD short IPv4,
	// hex-form IPv4-mapped/compatible IPv6, percent-encoding, or full-width digits.
	HTTPTrustObfuscatedIP HTTPTrustHeaderFlags = 1 << iota
	// HTTPTrustSyntaxInjection marks non-IP syntax or attack payloads (quotes, tags,
	// JNDI/EL expressions, SQL comments, shell delimiters, CRLF/NUL, path traversal)
	// injected inside a dedicated IP trust header.
	HTTPTrustSyntaxInjection
	// HTTPTrustMetadataTarget marks cloud instance metadata endpoints
	// (169.254.169.254, 100.100.100.200, 169.254.170.2, fd00:ec2::254, metadata.*)
	// appearing in client-IP or forwarded-host headers.
	HTTPTrustMetadataTarget
	// HTTPTrustLoopbackSpoof marks loopback/unspecified spoofing via untrusted bypass
	// headers, impossible hop topology (loopback followed by public hop), or under
	// UntrustedClientIPHeaders edge ingress policy.
	HTTPTrustLoopbackSpoof
	// HTTPTrustMultiHeaderConflict marks contradictory client-IP claims across
	// duplicate X-Forwarded-For headers or between XFF, X-Real-IP, Forwarded,
	// True-Client-IP, CF-Connecting-IP, and sibling proxy headers.
	HTTPTrustMultiHeaderConflict
	// HTTPTrustRouteOverride marks X-Original-URL, X-Rewrite-URL, X-Override-URL,
	// or X-Forwarded-URI overriding the request-line target or carrying traversal/admin probes.
	HTTPTrustRouteOverride
	// HTTPTrustHostAuthorityConflict marks disagreement between an absolute-URI
	// request-line authority and Host, conflicting multiple Host headers, or
	// poisoned X-Forwarded-Host / X-Host values.
	HTTPTrustHostAuthorityConflict
	// HTTPTrustCookieConflict denotes different spellings for one exact
	// cookie name on distinct request header lines.
	HTTPTrustCookieConflict
)

type ipScope uint8

const (
	ipScopeUnknown ipScope = iota
	ipScopePublic
	ipScopePrivate
	ipScopeLoopback
	ipScopeMetadata
)

type httpWireAlertKind uint8

const (
	wireAlertNone httpWireAlertKind = iota
	wireAlertTrustHeader
	wireAlertSmuggling
	wireAlertHPP
)

// httpWireIntegrityState tracks wire-level smuggling differentials and
// multi-header trust poisoning within a single request dissection with zero heap allocations.
type httpWireIntegrityState struct {
	smuggling    HTTPSmugglingFlags
	trust        HTTPTrustHeaderFlags
	alertKind    httpWireAlertKind
	alertSlot    int
	alertLoc     ParamLocation
	fallbackKind httpWireAlertKind
	fallbackSlot int
	reqAuthority []byte
	reqPath      []byte
	path         httpPathProjection
	reqMethod    string
	firstHost    []byte
	pendingXFHs  [4][]byte
	nPendingXFHs int
	declaredTr   [8][]byte
	nDeclaredTr  int
	firstCLVal   int
	hasValidCL   bool
	clDifferent  bool
	clSlot       int
	teSlot       int
	hostSlot     int

	// Cross-header client-IP consistency tracking
	seenOriginIP   bool
	firstOriginIP  netip.Addr
	firstOriginScp ipScope
	seenSingleIP   bool
	firstSingleIP  netip.Addr
	firstSingleHdr plans.TrustHeaderKind
	xffCount       int
	xffFirstScope  ipScope
}

func (s *httpWireIntegrityState) reset() {
	*s = httpWireIntegrityState{
		alertSlot:    -1,
		fallbackSlot: -1,
		firstCLVal:   -1,
		clSlot:       -1,
		teSlot:       -1,
		hostSlot:     -1,
	}
}

func (s *httpWireIntegrityState) recordFallback(kind httpWireAlertKind, slot int) {
	if s.fallbackKind == wireAlertNone {
		s.fallbackKind = kind
		s.fallbackSlot = slot
	}
}

func (s *httpWireIntegrityState) recordAlert(kind httpWireAlertKind, slot int, loc ParamLocation) {
	// Smuggling takes precedence over header poisoning if both occur, or keep earliest confirmed slot.
	if s.alertKind == wireAlertNone || (kind == wireAlertSmuggling && s.alertKind != wireAlertSmuggling) {
		s.alertKind = kind
		s.alertSlot = slot
		s.alertLoc = loc
	}
}

func (s *httpWireIntegrityState) recordEmbeddedSmuggle(slot int, loc ParamLocation) {
	s.alertKind = wireAlertSmuggling
	s.alertSlot = slot
	s.alertLoc = loc
}

type parsedTrustIP struct {
	addr            netip.Addr
	scope           ipScope
	valid           bool
	placeholder     bool
	obfuscated      bool
	literalLoopback bool
	syntaxInjection bool
}

func classifyAddrScope(addr netip.Addr) ipScope {
	if !addr.IsValid() {
		return ipScopeUnknown
	}
	u := addr.Unmap()
	if u.Is4() {
		b := u.As4()
		// Cloud metadata IPs: AWS/GCP/Azure 169.254.169.254, ECS 169.254.170.2,
		// AWS Time 169.254.169.123, Alibaba Cloud 100.100.100.200, Oracle 192.0.0.192
		if (b[0] == 169 && b[1] == 254 && ((b[2] == 169 && (b[3] == 254 || b[3] == 123 || b[3] == 253)) || (b[2] == 170 && b[3] == 2))) ||
			(b[0] == 100 && b[1] == 100 && b[2] == 100 && b[3] == 200) ||
			(b[0] == 192 && b[1] == 0 && b[2] == 0 && b[3] == 192) {
			return ipScopeMetadata
		}
		if u.IsLoopback() || u.IsUnspecified() || b[0] == 0 {
			return ipScopeLoopback
		}
		// RFC 1918, Link-Local 169.254/16, CGNAT 100.64/10
		if u.IsPrivate() || u.IsLinkLocalUnicast() || (b[0] == 100 && b[1] >= 64 && b[1] <= 127) {
			return ipScopePrivate
		}
		return ipScopePublic
	}
	// AWS IPv6 IMDS fd00:ec2::254
	b16 := u.As16()
	if b16[0] == 0xfd && b16[1] == 0x00 && b16[2] == 0x0e && b16[3] == 0xc2 &&
		b16[4] == 0 && b16[5] == 0 && b16[6] == 0 && b16[7] == 0 &&
		b16[8] == 0 && b16[9] == 0 && b16[10] == 0 && b16[11] == 0 &&
		b16[12] == 0 && b16[13] == 0 && b16[14] == 0x02 && b16[15] == 0x54 {
		return ipScopeMetadata
	}
	if u.IsLoopback() || u.IsUnspecified() {
		return ipScopeLoopback
	}
	if u.IsPrivate() || u.IsLinkLocalUnicast() {
		return ipScopePrivate
	}
	return ipScopePublic
}

// parseTrustIPToken validates and canonicalizes an IP token in zero heap allocations,
// detecting octal, hex, 32-bit decimal integer, BSD short-form IPv4, hex-mapped IPv6,
// percent-encoding, full-width homoglyphs, and non-IP exploit syntax injection.
func parseTrustIPToken(raw []byte, allowBracketV4, allowPlaceholder bool) parsedTrustIP {
	tok := trimASCIISpaceBytes(raw)
	if len(tok) == 0 {
		return parsedTrustIP{syntaxInjection: true}
	}
	// Strip one balanced pair of double quotes (RFC 7239 Forwarded quoted-string).
	if len(tok) >= 2 && tok[0] == '"' && tok[len(tok)-1] == '"' {
		tok = trimASCIISpaceBytes(tok[1 : len(tok)-1])
		if len(tok) == 0 {
			return parsedTrustIP{syntaxInjection: true}
		}
	}

	// Fast single-pass syntax-injection / obfuscation byte scan
	hasPercent, hasNonASCII, hasColon, hasDotDot := false, false, false, false
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		if c < 0x20 || c == 0x7f {
			return parsedTrustIP{syntaxInjection: true}
		}
		if c >= 0x80 {
			hasNonASCII = true
			continue
		}
		switch c {
		case '\'', '"', '<', '>', '`', '$', '{', '}', ';', '|', '\\', '/', '?', '&', '=', '(', ')', '*', '#', '@', ' ', '\t':
			return parsedTrustIP{syntaxInjection: true}
		case '%':
			hasPercent = true
		case ':':
			hasColon = true
		case '.':
			if i > 0 && tok[i-1] == '.' {
				hasDotDot = true
			}
		case '-':
			if i > 0 && tok[i-1] == '-' {
				return parsedTrustIP{syntaxInjection: true}
			}
		}
	}
	if hasDotDot && !hasColon {
		return parsedTrustIP{syntaxInjection: true}
	}
	if hasNonASCII {
		if isFullWidthIPObfuscation(tok) {
			return parsedTrustIP{valid: true, obfuscated: true, scope: ipScopeLoopback}
		}
		return parsedTrustIP{syntaxInjection: true}
	}
	if hasPercent {
		if dec, ok := tryPercentDecodeIPStack(tok); ok {
			res := parseTrustIPToken(dec, allowBracketV4, false)
			if res.valid {
				res.obfuscated = true
				res.literalLoopback = false
				return res
			}
		}
		return parsedTrustIP{syntaxInjection: true}
	}

	// RFC 7239 "unknown", unpopulated SDK/proxy placeholders, or "_obfuscated" node identifier
	if allowPlaceholder {
		if httpEqualFold(tok, "unknown") || httpEqualFold(tok, "undefined") ||
			httpEqualFold(tok, "null") || httpEqualFold(tok, "none") ||
			httpEqualFold(tok, "nil") || (len(tok) == 1 && tok[0] == '-') {
			return parsedTrustIP{valid: true, placeholder: true}
		}
		if tok[0] == '_' && len(tok) >= 2 && len(tok) <= 64 {
			ok := true
			for i := 1; i < len(tok); i++ {
				c := tok[i]
				if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
					ok = false
					break
				}
			}
			if ok {
				return parsedTrustIP{valid: true, placeholder: true}
			}
		}
	}

	// Bracketed [IPv6]:port or Exchange [IPv4]
	host := tok
	bracketed := false
	portObf := false
	if host[0] == '[' {
		closeIdx := bytes.IndexByte(host, ']')
		if closeIdx <= 1 {
			return parsedTrustIP{syntaxInjection: true}
		}
		rem := host[closeIdx+1:]
		host = host[1:closeIdx]
		bracketed = true
		if len(rem) > 0 {
			if rem[0] != ':' || !validDecimalPort(rem[1:], &portObf) {
				return parsedTrustIP{syntaxInjection: true}
			}
		}
	} else if firstColon := bytes.IndexByte(host, ':'); firstColon >= 0 && bytes.LastIndexByte(host, ':') == firstColon {
		// Single colon -> host:port (IPv6 always has >= 2 colons)
		if !validDecimalPort(host[firstColon+1:], &portObf) {
			return parsedTrustIP{syntaxInjection: true}
		}
		host = host[:firstColon]
		if len(host) == 0 {
			return parsedTrustIP{syntaxInjection: true}
		}
	}

	// Well-known literal loopback / metadata hostnames inside IP headers (RFC 6761 §6.3:
	// "localhost" and "*.localhost", plus trailing-dot / localdomain variants — NOT multi-label
	// public FQDNs like "localhost.ptlogin2.qq.com" whose registered TLD is not .localhost).
	if httpEqualFold(host, "localhost") || httpEqualFold(host, "localhost.") ||
		httpEqualFold(host, "localhost.localdomain") || httpEqualFold(host, "localhost.localdomain.") ||
		hasSuffixFoldASCII(host, ".localhost") || hasSuffixFoldASCII(host, ".localhost.") {
		return parsedTrustIP{valid: true, scope: ipScopeLoopback, obfuscated: true, literalLoopback: true}
	}
	if httpEqualFold(host, "metadata.google.internal") || httpEqualFold(host, "metadata") || httpEqualFold(host, "instance-data") {
		return parsedTrustIP{valid: true, scope: ipScopeMetadata, obfuscated: true}
	}

	// IPv6 path (>= 2 colons)
	if bytes.IndexByte(host, ':') >= 0 {
		// ParseAddr may retain its string in an error or zone. Copy only
		// IPv6 candidates, never force the outer decode scratch to escape.
		addr, err := netip.ParseAddr(string(host))
		if err != nil || !addr.Is6() {
			return parsedTrustIP{syntaxInjection: true}
		}
		obf := portObf
		if addr.Is4In6() {
			// "::ffff:7f00:1" (hex 4in6 without dotted quad) is an evasion representation.
			if bytes.IndexByte(host, '.') < 0 {
				obf = true
			}
		} else {
			// Deprecated RFC 4291 IPv4-compatible IPv6 "::127.0.0.1" / "::7f00:1" (top 96 bits 0, low 32 > 1)
			b16 := addr.As16()
			top96Zero := true
			for i := 0; i < 12; i++ {
				if b16[i] != 0 {
					top96Zero = false
					break
				}
			}
			if top96Zero && (b16[12] != 0 || b16[13] != 0 || b16[14] != 0 || b16[15] > 1) {
				obf = true
				v4 := netip.AddrFrom4([4]byte{b16[12], b16[13], b16[14], b16[15]})
				return parsedTrustIP{addr: v4, scope: classifyAddrScope(v4), valid: true, obfuscated: true}
			}
		}
		return parsedTrustIP{
			addr:       addr.Unmap(),
			scope:      classifyAddrScope(addr),
			valid:      true,
			obfuscated: obf,
		}
	}

	if bracketed && !allowBracketV4 {
		portObf = true
	}

	// IPv4 path: supports canonical 4-part decimal AND BSD inet_aton 1/2/3/4-part hex/octal/zero-padded forms
	addr, obf, ok := parseFlexibleIPv4(host)
	if !ok {
		return parsedTrustIP{syntaxInjection: true}
	}
	return parsedTrustIP{
		addr:       addr,
		scope:      classifyAddrScope(addr),
		valid:      true,
		obfuscated: obf || portObf,
	}
}

func validDecimalPort(p []byte, obf *bool) bool {
	if len(p) == 0 || len(p) > 5 {
		return false
	}
	if len(p) > 1 && p[0] == '0' {
		*obf = true
	}
	n := 0
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return false
		}
		n = n*10 + int(p[i]-'0')
	}
	return n >= 1 && n <= 65535
}

func parseFlexibleIPv4(host []byte) (netip.Addr, bool, bool) {
	f := ragel.ParseIPv4Numbers(host)
	ip, ok := f.Packed()
	if !ok || f.Longest > 16 {
		return netip.Addr{}, false, false
	}
	return netip.AddrFrom4([4]byte{byte(ip >> 24), byte(ip >> 16), byte(ip >> 8), byte(ip)}), f.Count != 4 || f.LeadingZero || f.Hex, true
}

func tryPercentDecodeIPStack(src []byte) ([]byte, bool) {
	if len(src) > 96 {
		return nil, false
	}
	var buf [96]byte
	n := 0
	for i := 0; i < len(src); i++ {
		if src[i] == '%' {
			if i+2 >= len(src) {
				return nil, false
			}
			ch, ok := decodeHexPair(src[i+1], src[i+2])
			if !ok {
				return nil, false
			}
			buf[n] = ch
			n++
			i += 2
		} else {
			buf[n] = src[i]
			n++
		}
	}
	// Copy to slice backed by stack array for immediate non-escaping parseTrustIPToken call
	out := make([]byte, n)
	copy(out, buf[:n])
	return out, true
}

// Keep validity separate from the value so that '0' and invalid bytes
// both decode to zero while only '0' satisfies the grammar.
var hexDigitValue = func() (table [256]byte) {
	for i := byte(0); i < 10; i++ {
		table['0'+i] = 0x80 | i
	}
	for i := byte(0); i < 6; i++ {
		table['a'+i] = 0x80 | (i + 10)
		table['A'+i] = table['a'+i]
	}
	return table
}()

func hexNibble(c byte) (byte, bool) {
	v := hexDigitValue[c]
	return v & 0x0f, v&0x80 != 0
}

func isFullWidthIPObfuscation(b []byte) bool {
	// Detects UTF-8 full-width digits (EF BC 90..99) or Ideographic/Fullwidth full stops (E3 80 82 / EF BC 8E / EF BD A1)
	sawFullWidth := false
	for i := 0; i < len(b); {
		if b[i] < 0x80 {
			c := b[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == '.' || c == ':' || c == '[' || c == ']') {
				return false
			}
			i++
			continue
		}
		if i+2 < len(b) {
			b0, b1, b2 := b[i], b[i+1], b[i+2]
			isFWDigit := b0 == 0xef && b1 == 0xbc && b2 >= 0x90 && b2 <= 0x99
			isFWDot := (b0 == 0xe3 && b1 == 0x80 && b2 == 0x82) ||
				(b0 == 0xef && b1 == 0xbc && b2 == 0x8e) ||
				(b0 == 0xef && b1 == 0xbd && b2 == 0xa1)
			if isFWDigit || isFWDot {
				sawFullWidth = true
				i += 3
				continue
			}
		}
		return false
	}
	return sawFullWidth
}

func asciiEqualFoldHost(a, b []byte) bool {
	a = stripDefaultPort(trimASCIISpaceBytes(a))
	b = stripDefaultPort(trimASCIISpaceBytes(b))
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if asciiLowerLUT[a[i]] != asciiLowerLUT[b[i]] {
			return false
		}
	}
	return true
}

func stripDefaultPort(h []byte) []byte {
	n := len(h)
	if n >= 3 && h[n-3] == ':' && h[n-2] == '8' && h[n-1] == '0' {
		return h[:n-3]
	}
	if n >= 4 && h[n-4] == ':' && h[n-3] == '4' && h[n-2] == '4' && h[n-1] == '3' {
		return h[:n-4]
	}
	return h
}

func isStandardHTTPMethodOverride(m []byte) bool {
	switch {
	case httpEqualFold(m, "PUT"), httpEqualFold(m, "PATCH"), httpEqualFold(m, "DELETE"),
		httpEqualFold(m, "GET"), httpEqualFold(m, "POST"), httpEqualFold(m, "HEAD"), httpEqualFold(m, "OPTIONS"):
		return true
	default:
		return false
	}
}

// hasEmbeddedHTTPRequestLine checks whether a desynchronized byte boundary
// (post-chunk surplus, post-Content-Length surplus, or CL/TE body) starts a
// smuggled secondary HTTP/1.x or HTTP/2 Cleartext (PRI * HTTP/2.0) request line.
func hasEmbeddedHTTPRequestLine(b []byte) bool {
	// Skip optional leading CR/LF/space padding used in smuggling desync prefix alignment
	i := 0
	for i < len(b) && i < 64 && (b[i] == '\r' || b[i] == '\n' || b[i] == ' ' || b[i] == '\t') {
		i++
	}
	rem := b[i:]
	if hasHTTPRequestLineAtStart(rem) {
		return true
	}
	// Also scan line beginnings within the first 4 KiB of desynchronized surplus
	limit := min(len(rem), 4096)
	for pos := 0; pos < limit; {
		nl := bytes.IndexByte(rem[pos:limit], '\n')
		if nl < 0 {
			break
		}
		next := pos + nl + 1
		if next < limit && hasHTTPRequestLineAtStart(rem[next:limit]) {
			return true
		}
		pos = next
	}
	return false
}

func hasHTTPRequestLineAtStart(line []byte) bool {
	if len(line) < 14 {
		return false
	}
	pm := embeddedReqPrefixPlan.MatchPrefix(line)
	if pm == 0 {
		return false
	}
	if pm&1 != 0 {
		return true
	}
	sp1 := bytes.IndexByte(line[:min(len(line), 8)], ' ')
	rest := line[sp1+1:]
	if len(rest) < 10 || (rest[0] != '/' && rest[0] != '*' && !httpHasPrefixFold(rest, "http://") && !httpHasPrefixFold(rest, "https://")) {
		return false
	}
	reqRest := rest[:min(len(rest), 2048)]
	if nl := bytes.IndexByte(reqRest, '\n'); nl >= 0 {
		reqRest = reqRest[:nl]
	}
	return findByteSeq(reqRest, http1ProtoMarker) >= 0
}
