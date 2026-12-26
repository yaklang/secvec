package secvec

import (
	"bytes"
	"net/netip"
	"strings"
	"unsafe"

	"github.com/yaklang/minirehs/ragel"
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
)

type ipScope uint8

const (
	ipScopeUnknown ipScope = iota
	ipScopePublic
	ipScopePrivate
	ipScopeLoopback
	ipScopeMetadata
)

type trustHeaderKind uint8

const (
	trustHeaderNone trustHeaderKind = iota
	trustHeaderIPChain
	trustHeaderSingleIP
	trustHeaderBypassIP
	trustHeaderForwarded7239
	trustHeaderForwardedHost
	trustHeaderRouteOverride
	trustHeaderMethodOverride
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
	firstSingleHdr trustHeaderKind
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

func (s *httpWireIntegrityState) onInsert(at int) {
	if s.alertSlot >= at {
		s.alertSlot++
	}
	if s.fallbackSlot >= at {
		s.fallbackSlot++
	}
	if s.clSlot >= at {
		s.clSlot++
	}
	if s.teSlot >= at {
		s.teSlot++
	}
	if s.hostSlot >= at {
		s.hostSlot++
	}
}

// An encoding anomaly is a fallback signal. It cannot establish a wire
// framing conflict or displace independent evidence inside a parsed field.
// Apply the same precedence to query strings and URL-encoded bodies.
func (s *httpWireIntegrityState) observeParameterRecord(raw []byte, start int, loc ParamLocation) {
	var record assignmentRecord
	record.read(raw)
	s.observeProjectedParameters(raw, start, loc, &record)
}

func (s *httpWireIntegrityState) observeProjectedParameters(raw []byte, start int, loc ParamLocation, r *assignmentRecord) {
	hp, overlong := r.proof(raw)
	switch {
	case overlong:
		s.recordFallback(wireAlertSmuggling, start)
	case hp.family == ClassHTTPSmuggling:
		s.recordAlert(wireAlertSmuggling, start, loc)
	case hp.family != "":
		s.recordFallback(wireAlertHPP, start)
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

func (s *httpWireIntegrityState) beginRequest(method string, rawReq, reqLine, target, rawPath []byte, checkBareLFUpfront bool) {
	s.reqMethod = method
	s.reqPath = rawPath
	if auth, userinfo := extractAbsoluteURIAuthority(target); len(auth) > 0 {
		s.reqAuthority = auth
		if userinfo {
			s.trust |= HTTPTrustHostAuthorityConflict
			s.recordAlert(wireAlertTrustHeader, -1, LocPath)
		}
	}
	// When UnfoldHeaders is off, dissectHTTP tracks mixed bare-LF inline during nextHTTPLine.
	if checkBareLFUpfront && hasMixedBareLFHeaders(rawReq, len(reqLine)) {
		s.smuggling |= HTTPSmuggleBareLF
	}
}

var inlineRequestHeaders = func() *miniMaskAC {
	var patterns []miniMaskACPat
	for _, version := range []string{"%20http/1.0%20", "%20http/1.1%20"} {
		for _, key := range []string{"host", "content-length", "transfer-encoding", "x-forwarded-for", "authorization"} {
			for _, sep := range []string{":", "%3a"} {
				patterns = append(patterns, miniMaskACPat{0, version + key + sep})
			}
		}
	}
	return newMiniMaskAC(patterns)
}()

func inlineEncodedRequestLineHeader(target []byte) bool {
	return len(target) >= 16 && len(target) <= 512 && inlineRequestHeaders.matches(target[1:]) != 0
}

func isHTTP2PseudoHeaderOnHTTP1(ln []byte) bool {
	for _, p := range [...]string{":method", ":path", ":authority", ":scheme", ":protocol", ":status", ":setting", ":rst-stream"} {
		if httpHasPrefixFold(ln, p) {
			after := trimASCIISpaceBytes(ln[len(p):])
			if len(after) > 0 && after[0] == ':' {
				return true
			}
		}
	}
	return false
}

const (
	pathWireAnomaly = iota
	pathPrivilege
	pathWirePercent
	pathSeparator
)

var pathPrivilegeSpecs = []miniMaskACPat{
	{pathPrivilege, ";admin=true"}, {pathPrivilege, ";admin=1"},
	{pathPrivilege, ";is_admin=true"}, {pathPrivilege, ";role=admin"},
}
var pathPrivilegeTokens = newMiniMaskAC(pathPrivilegeSpecs)
var pathWireTokens = func() *miniMaskAC {
	patterns := []miniMaskACPat{
		{pathWireAnomaly, "%ef%bc%8f"}, {pathWireAnomaly, "/..%2f"},
		{pathWireAnomaly, "%2e%2e%2f"}, {pathWireAnomaly, "%00"},
		{pathWireAnomaly, "%e2%88%95"}, {pathWireAnomaly, "..%5c"},
		{pathWireAnomaly, "/..;/"}, {pathWireAnomaly, "/.;/"},
		{pathWirePercent, "%"}, {pathSeparator, ";"}, {pathSeparator, "%3b"},
	}
	for _, t := range hppPercentPatterns {
		if t.bit == hppOverlong {
			patterns = append(patterns, miniMaskACPat{pathWireAnomaly, t.lit})
		}
	}
	return newMiniMaskAC(append(patterns, pathPrivilegeSpecs...))
}()

func inspectOuterRequestLineAndPath(reqLine, rawPath []byte, record ragel.Columns) httpWireAlertKind {
	if bytes.HasPrefix(reqLine, []byte("PRI ")) && containsMIMEFoldASCII(reqLine[:min(len(reqLine), 40)], "HTTP/2.0") {
		return wireAlertSmuggling
	}
	if rm, _, vr, wsAnom, ok := splitRequestRecord(reqLine, record); ok {
		for _, c := range rm {
			if c >= 'a' && c <= 'z' {
				return wireAlertSmuggling
			}
		}
		if wsAnom {
			return wireAlertSmuggling
		}
		if httpEqualFold(rm, "pri") || httpEqualFold(rm, "connect") ||
			httpEqualFold(rm, "trace") || httpEqualFold(rm, "track") || httpEqualFold(rm, "debug") {
			return wireAlertSmuggling
		}
		if !httpEqualFold(vr, "http/1.1") && !httpEqualFold(vr, "http/1.0") && !httpEqualFold(vr, "http/2") && !httpEqualFold(vr, "http/3") {
			return wireAlertSmuggling
		}
		if httpEqualFold(vr, "http/1.0") &&
			(httpEqualFold(rm, "delete") || httpEqualFold(rm, "put") || httpEqualFold(rm, "patch")) {
			return wireAlertSmuggling
		}
	}
	facts := pathWireTokens.matches(rawPath)
	if facts&(1<<pathWireAnomaly) != 0 {
		return wireAlertSmuggling
	}
	// A single unquote can produce ';' only from ';' or '%3b'.
	// Longer paths retain the wire interpretation and its original limit.
	if facts&(1<<pathSeparator) != 0 {
		var pbuf [1024]byte
		if len(rawPath) <= len(pbuf) && facts&(1<<pathWirePercent) != 0 {
			facts = pathPrivilegeTokens.matches(urlUnquoteLoose(rawPath, false, pbuf[:0]))
		}
		if facts&(1<<pathPrivilege) != 0 {
			return wireAlertHPP
		}
	}
	return wireAlertNone
}

func hasMixedBareLFHeaders(raw []byte, afterReqLine int) bool {
	sawCRLF := afterReqLine >= 2 && afterReqLine <= len(raw) && raw[afterReqLine-1] == '\r'
	sawBareLF := false
	limit := min(len(raw), 16384)
	for i := afterReqLine; i < limit; i++ {
		next := bytes.IndexByte(raw[i:limit], '\n')
		if next < 0 {
			break
		}
		i += next
		isCRLF := i > 0 && raw[i-1] == '\r'
		// Check for end-of-headers blank line
		lineStart := i
		if isCRLF {
			lineStart--
		}
		if lineStart == 0 || raw[lineStart-1] == '\n' {
			break
		}
		if isCRLF {
			sawCRLF = true
		} else {
			sawBareLF = true
		}
		if sawCRLF && sawBareLF {
			return true
		}
	}
	return false
}

func extractAbsoluteURIAuthority(target []byte) (authority []byte, hasUserinfo bool) {
	var rest []byte
	switch {
	case len(target) > 7 && httpHasPrefixFold(target, "http://"):
		rest = target[7:]
	case len(target) > 8 && httpHasPrefixFold(target, "https://"):
		rest = target[8:]
	default:
		return nil, false
	}
	end := len(rest)
	for i := 0; i < len(rest); i++ {
		if rest[i] == '/' || rest[i] == '?' || rest[i] == '#' {
			end = i
			break
		}
	}
	auth := rest[:end]
	if at := bytes.LastIndexByte(auth, '@'); at >= 0 {
		return auth[at+1:], true
	}
	return auth, false
}

func classifyTrustHeader(kLow []byte) (trustHeaderKind, string) {
	if len(kLow) < 6 {
		return trustHeaderNone, ""
	}
	switch kLow[0] {
	case 'x':
		if kLow[1] != '-' {
			return trustHeaderNone, ""
		}
	case 'f', 't':
	case 'c':
		if kLow[1] != 'f' && kLow[1] != 'l' {
			return trustHeaderNone, ""
		}
	default:
		return trustHeaderNone, ""
	}
	switch string(kLow) {
	case "x-forwarded-for":
		return trustHeaderIPChain, "x-forwarded-for"
	case "x-forwarded":
		return trustHeaderIPChain, "x-forwarded"
	case "forwarded-for":
		return trustHeaderIPChain, "forwarded-for"
	case "x-real-ip":
		return trustHeaderSingleIP, "x-real-ip"
	case "true-client-ip":
		return trustHeaderSingleIP, "true-client-ip"
	case "cf-connecting-ip":
		return trustHeaderSingleIP, "cf-connecting-ip"
	case "cf-connecting-ipv6":
		return trustHeaderSingleIP, "cf-connecting-ipv6"
	case "fastly-client-ip":
		return trustHeaderSingleIP, "fastly-client-ip"
	case "x-client-ip":
		return trustHeaderSingleIP, "x-client-ip"
	case "x-cluster-client-ip":
		return trustHeaderSingleIP, "x-cluster-client-ip"
	case "x-appengine-user-ip":
		return trustHeaderSingleIP, "x-appengine-user-ip"
	case "x-azure-clientip":
		return trustHeaderSingleIP, "x-azure-clientip"
	case "x-azure-socketip":
		return trustHeaderSingleIP, "x-azure-socketip"
	case "x-envoy-external-address":
		return trustHeaderSingleIP, "x-envoy-external-address"
	case "x-custom-ip-authorization":
		return trustHeaderBypassIP, "x-custom-ip-authorization"
	case "x-originating-ip":
		return trustHeaderBypassIP, "x-originating-ip"
	case "x-remote-ip":
		return trustHeaderBypassIP, "x-remote-ip"
	case "x-remote-addr":
		return trustHeaderBypassIP, "x-remote-addr"
	case "client-ip":
		return trustHeaderBypassIP, "client-ip"
	case "forwarded":
		return trustHeaderForwarded7239, "forwarded"
	case "x-forwarded-host":
		return trustHeaderForwardedHost, "x-forwarded-host"
	case "x-host":
		return trustHeaderForwardedHost, "x-host"
	case "x-original-host":
		return trustHeaderForwardedHost, "x-original-host"
	case "x-http-host-override":
		return trustHeaderForwardedHost, "x-http-host-override"
	case "x-forwarded-server":
		return trustHeaderForwardedHost, "x-forwarded-server"
	case "x-original-url":
		return trustHeaderRouteOverride, "x-original-url"
	case "x-rewrite-url":
		return trustHeaderRouteOverride, "x-rewrite-url"
	case "x-override-url":
		return trustHeaderRouteOverride, "x-override-url"
	case "x-forwarded-uri":
		return trustHeaderRouteOverride, "x-forwarded-uri"
	case "x-forwarded-path":
		return trustHeaderRouteOverride, "x-forwarded-path"
	case "x-invoke-path":
		return trustHeaderRouteOverride, "x-invoke-path"
	case "x-http-method-override":
		return trustHeaderMethodOverride, "x-http-method-override"
	case "x-http-method":
		return trustHeaderMethodOverride, "x-http-method"
	case "x-method-override":
		return trustHeaderMethodOverride, "x-method-override"
	case "x-original-method":
		return trustHeaderMethodOverride, "x-original-method"
	case "x-forwarded-method":
		return trustHeaderMethodOverride, "x-forwarded-method"
	default:
		return trustHeaderNone, ""
	}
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

	// Fast syntax-injection / obfuscation byte scan
	hasPercent := false
	hasNonASCII := false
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
		}
	}
	if bytes.Contains(tok, []byte("..")) && bytes.IndexByte(tok, ':') < 0 || bytes.Contains(tok, []byte("--")) {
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
	var parts [4]uint64
	numParts := 0
	obf := false
	rem := host
	for {
		if numParts >= 4 {
			return netip.Addr{}, false, false
		}
		var seg []byte
		if dot := bytes.IndexByte(rem, '.'); dot >= 0 {
			seg = rem[:dot]
			rem = rem[dot+1:]
			if len(seg) == 0 {
				return netip.Addr{}, false, false
			}
			val, segObf, ok := parseIPv4NumberPart(seg)
			if !ok {
				return netip.Addr{}, false, false
			}
			parts[numParts] = val
			obf = obf || segObf
			numParts++
		} else {
			if len(rem) == 0 {
				return netip.Addr{}, false, false
			}
			val, segObf, ok := parseIPv4NumberPart(rem)
			if !ok {
				return netip.Addr{}, false, false
			}
			parts[numParts] = val
			obf = obf || segObf
			numParts++
			break
		}
	}

	var ip32 uint32
	switch numParts {
	case 1:
		if parts[0] > 0xffffffff {
			return netip.Addr{}, false, false
		}
		ip32 = uint32(parts[0])
		obf = true
	case 2:
		if parts[0] > 0xff || parts[1] > 0xffffff {
			return netip.Addr{}, false, false
		}
		ip32 = uint32(parts[0]<<24 | parts[1])
		obf = true
	case 3:
		if parts[0] > 0xff || parts[1] > 0xff || parts[2] > 0xffff {
			return netip.Addr{}, false, false
		}
		ip32 = uint32(parts[0]<<24 | parts[1]<<16 | parts[2])
		obf = true
	case 4:
		if parts[0] > 0xff || parts[1] > 0xff || parts[2] > 0xff || parts[3] > 0xff {
			return netip.Addr{}, false, false
		}
		ip32 = uint32(parts[0]<<24 | parts[1]<<16 | parts[2]<<8 | parts[3])
	}
	addr := netip.AddrFrom4([4]byte{byte(ip32 >> 24), byte(ip32 >> 16), byte(ip32 >> 8), byte(ip32)})
	return addr, obf, true
}

func parseIPv4NumberPart(seg []byte) (uint64, bool, bool) {
	if len(seg) == 0 || len(seg) > 16 {
		return 0, false, false
	}
	// Hexadecimal 0x... / 0X...
	if len(seg) > 2 && seg[0] == '0' && (seg[1] == 'x' || seg[1] == 'X') {
		var v uint64
		for i := 2; i < len(seg); i++ {
			c := seg[i]
			var d uint64
			switch {
			case c >= '0' && c <= '9':
				d = uint64(c - '0')
			case c >= 'a' && c <= 'f':
				d = uint64(c-'a') + 10
			case c >= 'A' && c <= 'F':
				d = uint64(c-'A') + 10
			default:
				return 0, false, false
			}
			v = (v << 4) | d
			if v > 0xffffffff {
				return 0, false, false
			}
		}
		return v, true, true
	}
	// Leading zero -> octal (if all digits 0..7) or zero-padded decimal (parser differential!)
	if len(seg) > 1 && seg[0] == '0' {
		allOct := true
		for i := 1; i < len(seg); i++ {
			if seg[i] < '0' || seg[i] > '9' {
				return 0, false, false
			}
			if seg[i] > '7' {
				allOct = false
			}
		}
		base := uint64(10)
		if allOct {
			base = 8
		}
		var v uint64
		for i := 1; i < len(seg); i++ {
			v = v*base + uint64(seg[i]-'0')
			if v > 0xffffffff {
				return 0, false, false
			}
		}
		return v, true, true
	}
	var v uint64
	for i := 0; i < len(seg); i++ {
		if seg[i] < '0' || seg[i] > '9' {
			return 0, false, false
		}
		v = v*10 + uint64(seg[i]-'0')
		if v > 0xffffffff {
			return 0, false, false
		}
	}
	return v, false, true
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
			hi, ok1 := hexNibble(src[i+1])
			lo, ok2 := hexNibble(src[i+2])
			if !ok1 || !ok2 {
				return nil, false
			}
			buf[n] = (hi << 4) | lo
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

// inspectTrustHeader analyzes one IP/Forwarded/Host/Routing trust header at slotIdx.
// Returns an elevated wafBypassHdr score [0..1] and records behavioral alert attribution when poisoned.
func (s *httpWireIntegrityState) inspectTrustHeader(kind trustHeaderKind, hdrName string, vBytes []byte, slotIdx int, untrustedEdge bool) float64 {
	var score float64
	poisoned := false

	switch kind {
	case trustHeaderIPChain, trustHeaderSingleIP, trustHeaderBypassIP:
		if len(trimASCIISpaceBytes(vBytes)) == 0 {
			return 0
		}
		if kind == trustHeaderIPChain {
			s.xffCount++
		}
		rem := vBytes
		hopIdx := 0
		sawLoopbackBeforePublic := false
		prevWasLoopbackOrMeta := false
		var firstHop parsedTrustIP
		for {
			var elem []byte
			if comma := bytes.IndexByte(rem, ','); comma >= 0 {
				elem = rem[:comma]
				rem = rem[comma+1:]
				if kind == trustHeaderSingleIP {
					// Single-IP headers (X-Real-IP, CF-Connecting-IP, True-Client-IP, Fastly-Client-IP)
					// must never carry comma-chained hop lists!
					s.trust |= HTTPTrustMultiHeaderConflict
					poisoned = true
					score = max(score, 0.93)
				}
			} else {
				elem = rem
				rem = nil
			}
			p := parseTrustIPToken(elem, kind == trustHeaderBypassIP, true)
			if p.syntaxInjection {
				s.trust |= HTTPTrustSyntaxInjection
				poisoned = true
				score = max(score, 0.98)
			}
			if p.obfuscated {
				s.trust |= HTTPTrustObfuscatedIP
				poisoned = true
				score = max(score, 0.96)
			}
			if p.valid && !p.placeholder {
				if p.scope == ipScopeMetadata {
					s.trust |= HTTPTrustMetadataTarget
					poisoned = true
					score = max(score, 0.99)
				}
				if p.scope == ipScopeLoopback {
					if hopIdx == 0 || kind != trustHeaderIPChain || firstHop.scope != ipScopePublic {
						score = max(score, 0.88)
					}
					if kind == trustHeaderBypassIP || (untrustedEdge && (hopIdx == 0 || kind != trustHeaderIPChain || firstHop.scope != ipScopePublic)) {
						s.trust |= HTTPTrustLoopbackSpoof
						poisoned = true
						score = max(score, 0.96)
					}
				} else if p.scope == ipScopePrivate && untrustedEdge && hopIdx == 0 &&
					!(s.seenOriginIP && s.firstOriginScp == ipScopePublic) && !isInternalMeshHostBytes(s.firstHost) {
					s.trust |= HTTPTrustLoopbackSpoof
					poisoned = true
					score = max(score, 0.94)
				}
				if prevWasLoopbackOrMeta && p.scope == ipScopePublic {
					// Physically impossible topology: 127.0.0.1 / ::1 / 169.254.169.254 cannot route
					// out to a public proxy hop (proves external client forged XFF: 127.0.0.1).
					sawLoopbackBeforePublic = true
				}
				if p.scope == ipScopeLoopback || p.scope == ipScopeMetadata {
					prevWasLoopbackOrMeta = true
				}
				if hopIdx == 0 {
					firstHop = p
				}
			}
			hopIdx++
			if rem == nil {
				break
			}
		}
		if sawLoopbackBeforePublic {
			s.trust |= HTTPTrustLoopbackSpoof | HTTPTrustMultiHeaderConflict
			poisoned = true
			score = max(score, 0.97)
		}
		if firstHop.valid && !firstHop.placeholder {
			poisoned = s.checkOriginIPConsistency(kind, firstHop, poisoned, &score)
		}

	case trustHeaderForwarded7239:
		score, poisoned = s.inspectRFC7239Forwarded(vBytes, untrustedEdge)

	case trustHeaderForwardedHost:
		score, poisoned = s.inspectAuthority(vBytes, true)
		if !poisoned && len(vBytes) > 0 {
			if len(s.firstHost) > 0 {
				if !asciiEqualFoldHost(stripHostPortSlice(s.firstHost), stripHostPortSlice(vBytes)) {
					s.trust |= HTTPTrustHostAuthorityConflict
					poisoned = true
					score = max(score, 0.95)
				}
			} else if s.nPendingXFHs < len(s.pendingXFHs) {
				s.pendingXFHs[s.nPendingXFHs] = vBytes
				s.nPendingXFHs++
			}
		}

	case trustHeaderRouteOverride:
		score = 0.95
		s.trust |= HTTPTrustRouteOverride
		// Alert if overriding to a different target than the request line, or carrying path traversal / null / encoded slash.
		vTrim := trimASCIISpaceBytes(vBytes)
		if len(vTrim) == 0 || !bytes.Equal(vTrim, s.reqPath) ||
			bytes.Contains(vTrim, []byte("..")) || containsMIMEFoldASCII(vTrim, "%2e") ||
			containsMIMEFoldASCII(vTrim, "%2f") || containsMIMEFoldASCII(vTrim, "%00") {
			poisoned = true
		}

	case trustHeaderMethodOverride:
		s.trust |= HTTPTrustRouteOverride
		score = 0.85
		vTrim := trimASCIISpaceBytes(vBytes)
		if len(vTrim) == 0 || !isStandardHTTPMethodOverride(vTrim) ||
			hdrName == "x-method-override" || hdrName == "x-http-method" ||
			httpEqualFold(vTrim, "delete") || (s.reqMethod == "GET" && !httpEqualFold(vTrim, "post")) || s.reqMethod == "HEAD" {
			s.trust |= HTTPTrustSyntaxInjection
			poisoned = true
			score = 0.96
		}
	}

	if poisoned && slotIdx >= 0 {
		s.recordAlert(wireAlertTrustHeader, slotIdx, LocHeader)
	}
	return score
}

func (s *httpWireIntegrityState) checkOriginIPConsistency(kind trustHeaderKind, firstHop parsedTrustIP, poisoned bool, score *float64) bool {
	if kind == trustHeaderIPChain {
		if s.xffCount > 1 && s.xffFirstScope != ipScopeUnknown && s.xffFirstScope != firstHop.scope &&
			(s.xffFirstScope == ipScopeLoopback || firstHop.scope == ipScopeLoopback ||
				s.xffFirstScope == ipScopePrivate && firstHop.scope == ipScopePublic ||
				s.xffFirstScope == ipScopePublic && firstHop.scope == ipScopePrivate) {
			// Duplicate X-Forwarded-For headers with contradictory client-IP scope (first-header vs last-header differential!)
			s.trust |= HTTPTrustMultiHeaderConflict
			*score = max(*score, 0.97)
			poisoned = true
		}
		if s.xffFirstScope == ipScopeUnknown {
			s.xffFirstScope = firstHop.scope
		}
	}
	if kind == trustHeaderSingleIP {
		if s.seenSingleIP && s.firstSingleIP != firstHop.addr {
			// Two authoritative single-IP proxy headers (e.g., X-Real-IP vs CF-Connecting-IP / True-Client-IP) disagree!
			// Note: allow Public + Private only when X-Real-IP holds local LB IP? No: X-Real-IP, True-Client-IP,
			// CF-Connecting-IP, Fastly-Client-IP all represent the single origin client IP; if one is loopback or both
			// are distinct single-IP claims (unless one is Private LB and the other Public CDN? Wait: X-Real-IP is sometimes
			// set by inner Nginx to outer Envoy's Private IP while CF-Connecting-IP is Public!).
			// So trigger deterministic poisoning when:
			// 1) Either claims Loopback/Metadata while the other differs, OR
			// 2) Both have the SAME scope (e.g. two different Public IPs!) or identical header kind repeated!
			if firstHop.scope == ipScopeLoopback || firstHop.scope == ipScopeMetadata ||
				s.firstOriginScp == ipScopeLoopback || s.firstOriginScp == ipScopeMetadata ||
				firstHop.scope == s.firstOriginScp {
				s.trust |= HTTPTrustMultiHeaderConflict
				*score = max(*score, 0.96)
				poisoned = true
			}
		}
		if !s.seenSingleIP {
			s.seenSingleIP = true
			s.firstSingleIP = firstHop.addr
			s.firstSingleHdr = kind
		}
	}
	if s.seenOriginIP {
		// Cross-header Loopback vs Public contradiction (e.g. X-Forwarded-For: 127.0.0.1 with CF-Connecting-IP: 203.0.113.5,
		// or X-Forwarded-For: 203.0.113.5 with X-Real-IP: 127.0.0.1)
		if (s.firstOriginScp == ipScopeLoopback && firstHop.scope == ipScopePublic) ||
			(s.firstOriginScp == ipScopePublic && firstHop.scope == ipScopeLoopback) {
			s.trust |= HTTPTrustLoopbackSpoof | HTTPTrustMultiHeaderConflict
			*score = max(*score, 0.97)
			poisoned = true
		}
	} else {
		s.seenOriginIP = true
		s.firstOriginIP = firstHop.addr
		s.firstOriginScp = firstHop.scope
	}
	return poisoned
}

func isInternalMeshHostBytes(host []byte) bool {
	h := trimASCIISpaceBytes(host)
	if len(h) == 0 {
		return false
	}
	if colon := bytes.LastIndexByte(h, ':'); colon > 0 && bytes.IndexByte(h, ']') < 0 {
		h = h[:colon]
	}
	for _, suf := range [...]string{".svc.cluster.local", ".cluster.local", ".svc", ".internal", ".local", ".corp", ".lan", ".intranet"} {
		if len(h) > len(suf) && httpEqualFold(h[len(h)-len(suf):], suf) {
			return true
		}
	}
	return false
}

func (s *httpWireIntegrityState) inspectRFC7239Forwarded(vBytes []byte, untrustedEdge bool) (float64, bool) {
	if len(vBytes) == 0 {
		s.trust |= HTTPTrustSyntaxInjection
		return 0.94, true
	}
	var score float64
	poisoned := false
	prevLoopback := false
	sawFirstFor := false
	var firstFor parsedTrustIP

	// RFC 7239: comma-separated elements, each semicolon-separated key=value pairs (respecting quotes)
	i := 0
	for i < len(vBytes) {
		elemEnd := nextUnquotedDelim(vBytes, i, ',')
		elem := trimASCIISpaceBytes(vBytes[i:elemEnd])
		i = elemEnd + 1
		if len(elem) == 0 {
			s.trust |= HTTPTrustSyntaxInjection
			return 0.95, true
		}
		j := 0
		for j < len(elem) {
			paramEnd := nextUnquotedDelim(elem, j, ';')
			param := trimASCIISpaceBytes(elem[j:paramEnd])
			j = paramEnd + 1
			if len(param) == 0 {
				continue
			}
			eq := bytes.IndexByte(param, '=')
			if eq <= 0 {
				s.trust |= HTTPTrustSyntaxInjection
				poisoned = true
				score = max(score, 0.96)
				continue
			}
			k := trimASCIISpaceBytes(param[:eq])
			v := trimASCIISpaceBytes(param[eq+1:])
			switch {
			case httpEqualFold(k, "for"):
				p := parseTrustIPToken(v, false, true)
				if p.syntaxInjection {
					s.trust |= HTTPTrustSyntaxInjection
					poisoned = true
					score = max(score, 0.98)
				}
				if p.obfuscated {
					s.trust |= HTTPTrustObfuscatedIP
					poisoned = true
					score = max(score, 0.96)
				}
				if p.valid && !p.placeholder {
					if p.scope == ipScopeMetadata {
						s.trust |= HTTPTrustMetadataTarget
						poisoned = true
						score = max(score, 0.99)
					}
					if p.scope == ipScopeLoopback && untrustedEdge {
						s.trust |= HTTPTrustLoopbackSpoof
						poisoned = true
						score = max(score, 0.96)
					}
					if prevLoopback && p.scope == ipScopePublic {
						s.trust |= HTTPTrustLoopbackSpoof | HTTPTrustMultiHeaderConflict
						poisoned = true
						score = max(score, 0.97)
					}
					if p.scope == ipScopeLoopback || p.scope == ipScopeMetadata {
						prevLoopback = true
					}
					if !sawFirstFor {
						sawFirstFor = true
						firstFor = p
					}
				}
			case httpEqualFold(k, "by"):
				p := parseTrustIPToken(v, false, true)
				if p.syntaxInjection {
					s.trust |= HTTPTrustSyntaxInjection
					poisoned = true
					score = max(score, 0.96)
				}
				if p.obfuscated {
					s.trust |= HTTPTrustObfuscatedIP
					poisoned = true
					score = max(score, 0.95)
				}
				if p.valid && p.scope == ipScopeMetadata {
					s.trust |= HTTPTrustMetadataTarget
					poisoned = true
					score = max(score, 0.99)
				}
			case httpEqualFold(k, "host"):
				unq := stripBalancedQuotes(v)
				hScore, hPoison := s.inspectAuthority(unq, true)
				if !hPoison && len(unq) > 0 {
					if len(s.firstHost) > 0 {
						if !asciiEqualFoldHost(stripHostPortSlice(s.firstHost), stripHostPortSlice(unq)) {
							s.trust |= HTTPTrustHostAuthorityConflict
							hPoison = true
							hScore = max(hScore, 0.95)
						}
					} else if s.nPendingXFHs < len(s.pendingXFHs) {
						s.pendingXFHs[s.nPendingXFHs] = unq
						s.nPendingXFHs++
					}
				}
				if hScore > score {
					score = hScore
				}
				poisoned = poisoned || hPoison
			case httpEqualFold(k, "proto"):
				unq := stripBalancedQuotes(v)
				if !httpEqualFold(unq, "http") && !httpEqualFold(unq, "https") && !httpEqualFold(unq, "ws") && !httpEqualFold(unq, "wss") {
					s.trust |= HTTPTrustSyntaxInjection
					poisoned = true
					score = max(score, 0.94)
				}
			}
		}
	}
	if sawFirstFor && firstFor.valid && !firstFor.placeholder {
		poisoned = s.checkOriginIPConsistency(trustHeaderIPChain, firstFor, poisoned, &score)
	}
	return score, poisoned
}

func (s *httpWireIntegrityState) inspectAuthority(vBytes []byte, forwarded bool) (float64, bool) {
	v := trimASCIISpaceBytes(vBytes)
	if len(v) == 0 {
		s.trust |= HTTPTrustHostAuthorityConflict
		return 0.92, true
	}
	// Multiple comma-separated hosts with distinct values or path/userinfo/query/exploit syntax inside Host
	if comma := bytes.IndexByte(v, ','); comma >= 0 {
		first := trimASCIISpaceBytes(v[:comma])
		rest := trimASCIISpaceBytes(v[comma+1:])
		if !asciiEqualFoldHost(first, rest) {
			s.trust |= HTTPTrustHostAuthorityConflict
			return 0.94, true
		}
		v = first
	}
	hasDigitOrPct := false
	colonPos := -1
	colonCount := 0
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c <= 0x20 || c >= 0x7f {
			s.trust |= HTTPTrustHostAuthorityConflict | HTTPTrustSyntaxInjection
			return 0.97, true
		}
		switch c {
		case '/', '\\', '@', '?', '#', '\'', '"', '<', '>', '`', '$', '{', '}', ';', '|', '&', '=':
			s.trust |= HTTPTrustHostAuthorityConflict | HTTPTrustSyntaxInjection
			return 0.98, true
		case '%', '[':
			hasDigitOrPct = true
		case ':':
			colonCount++
			colonPos = i
		default:
			if c >= '0' && c <= '9' && colonCount == 0 {
				hasDigitOrPct = true
			}
		}
	}
	hostOnly := v
	if colonCount == 1 && colonPos >= 0 {
		hostOnly = v[:colonPos]
	}
	if !hasDigitOrPct && colonCount <= 1 && len(hostOnly) > 0 {
		c0 := hostOnly[0] | 0x20
		if c0 != 'l' && c0 != 'm' && c0 != 'i' &&
			!hasSuffixFoldASCII(hostOnly, ".localhost") && !hasSuffixFoldASCII(hostOnly, ".localhost.") {
			return 0, false
		}
	}
	// A literal loopback name is a valid request destination. It is not
	// evidence of a disguised IP unless presented as a proxy override.
	// Conflicts with the request target and duplicate hosts are checked
	// independently by inspectHostHeader.
	p := parseTrustIPToken(v, false, false)
	if p.valid {
		if p.scope == ipScopeMetadata {
			s.trust |= HTTPTrustMetadataTarget | HTTPTrustHostAuthorityConflict
			return 0.99, true
		}
		if p.obfuscated && (forwarded || !p.literalLoopback) {
			s.trust |= HTTPTrustObfuscatedIP | HTTPTrustHostAuthorityConflict
			return 0.96, true
		}
	}
	return 0, false
}

func (s *httpWireIntegrityState) inspectHostHeader(vBytes []byte, badName bool) (poisoned bool) {
	if badName {
		s.trust |= HTTPTrustHostAuthorityConflict
		poisoned = true
	}
	if len(s.firstHost) > 0 && !asciiEqualFoldHost(s.firstHost, vBytes) {
		// Multiple Host headers with distinct values (RFC 9112 Host routing / cache-poisoning attack)
		s.trust |= HTTPTrustHostAuthorityConflict
		poisoned = true
	}
	if len(s.firstHost) == 0 {
		s.firstHost = vBytes
		for i := 0; i < s.nPendingXFHs; i++ {
			if !asciiEqualFoldHost(stripHostPortSlice(vBytes), stripHostPortSlice(s.pendingXFHs[i])) {
				s.trust |= HTTPTrustHostAuthorityConflict
				poisoned = true
			}
		}
	}
	if len(s.reqAuthority) > 0 && len(vBytes) > 0 && !asciiEqualFoldHost(s.reqAuthority, vBytes) {
		// Absolute-URI request target authority disagrees with Host header
		s.trust |= HTTPTrustHostAuthorityConflict
		poisoned = true
	}
	if _, hPoison := s.inspectAuthority(vBytes, false); hPoison {
		poisoned = true
	}
	return poisoned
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
	if bytes.HasSuffix(h, []byte(":80")) {
		return h[:len(h)-3]
	}
	if bytes.HasSuffix(h, []byte(":443")) {
		return h[:len(h)-4]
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

func nextUnquotedDelim(b []byte, start int, delim byte) int {
	inQuote := false
	for i := start; i < len(b); i++ {
		if b[i] == '"' {
			inQuote = !inQuote
			continue
		}
		if inQuote && b[i] == '\\' && i+1 < len(b) {
			i++
			continue
		}
		if !inQuote && b[i] == delim {
			return i
		}
	}
	return len(b)
}

func stripBalancedQuotes(b []byte) []byte {
	if len(b) >= 2 && b[0] == '"' && b[len(b)-1] == '"' {
		return b[1 : len(b)-1]
	}
	return b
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
	if bytes.HasPrefix(line, []byte("PRI * HTTP/2.0")) {
		return true
	}
	sp1 := bytes.IndexByte(line[:min(len(line), 12)], ' ')
	if sp1 < 3 {
		return false
	}
	switch string(line[:sp1]) {
	case "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE", "CONNECT":
	default:
		return false
	}
	rest := line[sp1+1:]
	if len(rest) < 10 || (rest[0] != '/' && rest[0] != '*' && !httpHasPrefixFold(rest, "http://") && !httpHasPrefixFold(rest, "https://")) {
		return false
	}
	nl := bytes.IndexByte(rest[:min(len(rest), 2048)], '\n')
	var reqRest []byte
	if nl >= 0 {
		reqRest = rest[:nl]
		if len(reqRest) > 0 && reqRest[len(reqRest)-1] == '\r' {
			reqRest = reqRest[:len(reqRest)-1]
		}
	} else {
		reqRest = rest[:min(len(rest), 2048)]
	}
	return bytes.HasSuffix(reqRest, []byte(" HTTP/1.1")) || bytes.HasSuffix(reqRest, []byte(" HTTP/1.0")) ||
		strings.Contains(unsafe.String(unsafe.SliceData(reqRest), len(reqRest)), " HTTP/1.")
}

func isForbiddenChunkTrailerKey(key []byte) bool {
	switch {
	case httpEqualFold(key, "content-length"),
		httpEqualFold(key, "transfer-encoding"),
		httpEqualFold(key, "host"),
		httpEqualFold(key, "content-type"),
		httpEqualFold(key, "content-encoding"),
		httpEqualFold(key, "authorization"),
		httpEqualFold(key, "proxy-authorization"),
		httpEqualFold(key, "cookie"),
		httpEqualFold(key, "te"),
		httpEqualFold(key, "trailer"),
		httpEqualFold(key, "x-forwarded-for"),
		httpEqualFold(key, "x-real-ip"),
		httpEqualFold(key, "forwarded"),
		httpEqualFold(key, "x-original-url"),
		httpEqualFold(key, "x-rewrite-url"),
		httpEqualFold(key, "x-override-url"),
		httpEqualFold(key, "set-cookie"),
		httpEqualFold(key, "x-admin"),
		httpEqualFold(key, "x-role"),
		httpEqualFold(key, "x-user"),
		httpEqualFold(key, "x-http-method-override"),
		httpEqualFold(key, "x-forwarded-host"):
		return true
	default:
		return false
	}
}
