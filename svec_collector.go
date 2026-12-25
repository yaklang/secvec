// Copyright (c) 2026 yaklang.io
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Yaklang-Commercial

package secvec

import (
	"math"
	"net/netip"
	"unsafe"
)

// ==================== Shared HTTP/Payload collection state ====================

type svecPathKind uint8

const (
	svecPathStatic svecPathKind = iota
	svecPathInt
	svecPathUUID
	svecPathHex
	svecPathSuspect
)

type svecFieldSummary struct {
	index      int
	slotIdx    int
	locIndex   uint8
	container  uint8
	depth      int
	eligible   bool
	ambient    bool
	credential bool
	purityHint float32
	fieldID    uint32
	raw        []byte
}

// svecCollector is an inline value-type side-car on the HTTP workspace and
// the shared payload observation builder. It has no per-request heap state
// when warmed and is only touched when state collection is enabled.
type svecCollector struct {
	salt [32]byte
	lex  *StateExtractLexicon
	// Active flag is deliberately kept in the workspace; collector itself is
	// inert unless its owner links it through httpRegionBudget.svec.
	fields []svecFieldSummary

	s1 [8]float32
	s2 [8]float32

	prevHdr  [48]byte
	prevHdrN uint8

	hdrCount    int
	cookieCount int

	hasUA, uaBrowser                                bool
	hasAccept, hasAcceptLang, hasSecFetch, hasSecCH bool
	uaAutomation                                    float32
	authPresence                                    float32
	sessionQuality                                  float32
	sessionHash                                     uint64
	hasSession                                      bool
	sessionPrio                                     uint8
	hasCookieValue                                  bool

	proxyHeaders        int
	xffHops             int
	trustProxyHeaders   bool
	proxyClientAddr     netip.Addr
	proxyClientAddrPrio uint8

	hostBuf [128]byte
	hostLen uint8
	overBuf [16]byte
	overLen uint8
	overCls uint8

	methodClass   uint8
	routeInited   bool
	routeFinished bool
	epRouteHash   uint64

	hasHPPJoined    bool
	omittedParams   int
	focusSuspicious bool

	pathDynInt   bool
	pathDynUUID  bool
	pathDynHex   bool
	pathLeafKind svecPathKind

	hasPrimaryIntID    bool
	primaryIntID       int64
	primaryIntPrio     uint8
	primaryIntFromPath bool
	primaryParamInt    bool
	paramOpaque        bool

	hasBody      bool
	hasRPC       bool
	containerMax float32

	bizAuthField    bool
	bizContentField bool

	endpointParamCount int
}

func (c *svecCollector) begin(meta ObserveMeta) {
	if c == nil {
		return
	}
	fields := c.fields
	if cap(fields) > 0 {
		clear(fields[:cap(fields)])
	}
	*c = svecCollector{}
	c.salt = meta.TenantSalt
	c.lex = meta.Lexicon
	if c.lex == nil {
		c.lex = DefaultStateExtractLexicon()
	}
	c.trustProxyHeaders = meta.TrustProxyHeaders
	c.fields = fields[:0]
	if len(meta.SessionKey) > 0 {
		c.captureTrustedSession(meta.SessionKey, 6, 1.0)
	}
}

// releaseRaw drops all input-buffer references retained for focus election.
func (c *svecCollector) releaseRaw() {
	if c == nil {
		return
	}
	for i := range c.fields {
		c.fields[i].raw = nil
	}
}

func svecClassifyMethod(m string) uint8 {
	b := stringBytesView(m)
	switch {
	case asciiEqualFoldLowerBytes(b, "head") || asciiEqualFoldLowerBytes(b, "options"):
		return 0
	case asciiEqualFoldLowerBytes(b, "get"):
		return 1
	case asciiEqualFoldLowerBytes(b, "post"):
		return 2
	case asciiEqualFoldLowerBytes(b, "put") || asciiEqualFoldLowerBytes(b, "patch"):
		return 3
	case asciiEqualFoldLowerBytes(b, "delete"):
		return 4
	default:
		return 5
	}
}

func svecClassifyMethodUpper(b []byte) uint8 {
	switch {
	case asciiEqualFoldLowerBytes(b, "head") || asciiEqualFoldLowerBytes(b, "options"):
		return 0
	case asciiEqualFoldLowerBytes(b, "get"):
		return 1
	case asciiEqualFoldLowerBytes(b, "post"):
		return 2
	case asciiEqualFoldLowerBytes(b, "put") || asciiEqualFoldLowerBytes(b, "patch"):
		return 3
	case asciiEqualFoldLowerBytes(b, "delete"):
		return 4
	default:
		return 5
	}
}

func (c *svecCollector) setMethod(m string) {
	if c == nil {
		return
	}
	svecProjectLowerStringToken(c.s2[:], svecDomainEndpoint, m, 1.6)
	c.methodClass = svecClassifyMethod(m)
	c.routeInited = true
}

func svecRouteEndpointHash(endpoint []byte) uint64 {
	h := svecSketchSeed ^ svecDomainRoute ^ uint64(len(endpoint))*0x9e3779b97f4a7c15
	h = svecHashUpdate(h, endpoint)
	return svecMix64(h)
}

func (c *svecCollector) finishRoute(endpoint []byte) {
	if c == nil || !c.routeInited {
		return
	}
	c.epRouteHash = svecRouteEndpointHash(endpoint)
	c.routeFinished = true
}

func (c *svecCollector) exactRouteKeyFor(meta ObserveMeta, endpoint []byte) uint64 {
	if meta.RouteKey != "" {
		h := svecSketchSeed ^ svecDomainRoute ^ uint64(len(meta.RouteKey))*0x9e3779b97f4a7c15
		h = svecHashStringUpdate(h, meta.RouteKey)
		return svecMix64(h)
	}
	var epHash uint64
	if c != nil && c.routeFinished {
		epHash = c.epRouteHash
	} else if len(endpoint) > 0 {
		epHash = svecRouteEndpointHash(endpoint)
	} else if c != nil && c.epRouteHash != 0 {
		epHash = c.epRouteHash
	}
	if c == nil || (c.hostLen == 0 && c.overLen == 0) {
		return epHash
	}
	h := svecSketchSeed ^ svecDomainRoute ^ 0x243f6a8885a308d3
	if c.hostLen > 0 {
		h = (h ^ 1) * 0x100000001b3
		h = svecHashUpdate(h, c.hostBuf[:c.hostLen])
	}
	if c.overLen > 0 {
		h = (h ^ 2) * 0x100000001b3
		h = svecHashUpdate(h, c.overBuf[:c.overLen])
	}
	h = (h ^ 3) * 0x100000001b3
	h = (h ^ epHash) * 0x100000001b3
	return svecMix64(h)
}

func (c *svecCollector) captureHost(value []byte) {
	v := trimASCIISpaceBytes(value)
	if len(v) == 0 {
		return
	}
	trimmed := v
	if v[0] == '[' {
		end := -1
		for i := 1; i < len(v); i++ {
			if v[i] == ']' {
				end = i
				break
			}
		}
		if end > 0 && end+1 < len(v) && v[end+1] == ':' {
			port := v[end+2:]
			if len(port) == 2 && port[0] == '8' && port[1] == '0' ||
				len(port) == 3 && port[0] == '4' && port[1] == '4' && port[2] == '3' {
				trimmed = v[:end+1]
			}
		}
	} else {
		colons := 0
		last := -1
		for i := 0; i < len(v); i++ {
			if v[i] == ':' {
				colons++
				last = i
			}
		}
		if colons == 1 {
			port := v[last+1:]
			if len(port) == 2 && port[0] == '8' && port[1] == '0' ||
				len(port) == 3 && port[0] == '4' && port[1] == '4' && port[2] == '3' {
				trimmed = v[:last]
			}
		}
	}
	n := len(trimmed)
	if n > len(c.hostBuf) {
		n = len(c.hostBuf)
	}
	for i := 0; i < n; i++ {
		c.hostBuf[i] = asciiLowerLUT[trimmed[i]]
	}
	c.hostLen = uint8(n)
}

func (c *svecCollector) captureMethodOverride(value []byte) {
	v := trimASCIISpaceBytes(value)
	if len(v) < 3 || len(v) > 12 || len(v) > len(c.overBuf) {
		return
	}
	for i := 0; i < len(v); i++ {
		ch := v[i]
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')) {
			return
		}
	}
	for i := 0; i < len(v); i++ {
		ch := asciiLowerLUT[v[i]]
		if ch >= 'a' && ch <= 'z' {
			ch -= 'a' - 'A'
		}
		c.overBuf[i] = ch
	}
	c.overLen = uint8(len(v))
	c.overCls = svecClassifyMethodUpper(c.overBuf[:len(v)])
}

func (c *svecCollector) addPathStatic(seg []byte, leaf bool) {
	if c == nil {
		return
	}
	svecProjectLowerToken(c.s2[:], svecDomainEndpoint, seg, 1.3)
	if leaf {
		c.pathLeafKind = svecPathStatic
	}
}

func (c *svecCollector) addPathDynamic(kind svecPathKind, seg []byte, leaf bool) {
	if c == nil {
		return
	}
	switch kind {
	case svecPathInt:
		svecProjectStringToken(c.s2[:], svecDomainEndpointDyn, "{int}", 1.1)
		c.pathDynInt = true
		if v, ok := svecParseInt64Digits(seg); ok {
			c.capturePrimaryIntID(v, 3, true, false, true)
		}
	case svecPathUUID:
		svecProjectStringToken(c.s2[:], svecDomainEndpointDyn, "{uuid}", 1.1)
		c.pathDynUUID = true
	case svecPathHex:
		svecProjectStringToken(c.s2[:], svecDomainEndpointDyn, "{hex}", 1.1)
		c.pathDynHex = true
	default:
		svecProjectStringToken(c.s2[:], svecDomainEndpointDyn, "{suspect}", 1.1)
	}
	if leaf {
		c.pathLeafKind = kind
	}
}

func (c *svecCollector) capturePrimaryIntID(v int64, prio uint8, fromPath, fromParam, overwriteEqual bool) {
	if c == nil || prio == 0 {
		return
	}
	if c.hasPrimaryIntID {
		if prio < c.primaryIntPrio {
			return
		}
		if prio == c.primaryIntPrio && !overwriteEqual {
			return
		}
	}
	c.hasPrimaryIntID = true
	c.primaryIntID = v
	c.primaryIntPrio = prio
	c.primaryIntFromPath = fromPath
	c.primaryParamInt = fromParam
}

func (c *svecCollector) addHeader(kLow, value []byte) {
	if c == nil {
		return
	}
	if c.lex == nil {
		c.lex = DefaultStateExtractLexicon()
	}
	// Proxy headers are always inspected for hop anomaly and trusted-client
	// extraction before CDN/gateway trace stripping.
	if c.lex.IsProxyHeader(kLow) {
		c.proxyHeaders++
		hops := 1
		for _, b := range value {
			if b == ',' {
				hops++
			}
		}
		c.xffHops += hops
		if c.trustProxyHeaders {
			c.observeProxyClientAddr(kLow, value)
		}
	}
	// CDN / service-mesh / gateway trace headers never shape the portable
	// client-stack subspace or its adjacent-header bigrams.
	if c.lex.IsInfraTraceHeader(kLow) {
		return
	}
	c.hdrCount++
	svecProjectLowerToken(c.s1[:], svecDomainClientHeader, kLow, .8)
	if c.prevHdrN > 0 {
		svecProjectBigram(c.s1[:], svecDomainClientBigram, c.prevHdr[:c.prevHdrN], kLow, 1.2)
	}
	n := copy(c.prevHdr[:], kLow)
	c.prevHdrN = uint8(n)

	switch {
	case svecBytesEqualFoldASCII(kLow, "user-agent"):
		c.hasUA = true
		browser, auto, core := c.lex.UAScore(value)
		c.uaBrowser = browser
		if auto > c.uaAutomation {
			c.uaAutomation = auto
		}
		if core != "" {
			svecProjectStringToken(c.s1[:], svecDomainClientUA, core, 1.0)
		}
	case svecBytesEqualFoldASCII(kLow, "accept"):
		c.hasAccept = true
	case svecBytesEqualFoldASCII(kLow, "accept-language"):
		c.hasAcceptLang = true
	case httpHasPrefixFold(kLow, "sec-fetch-"):
		c.hasSecFetch = true
	case svecBytesEqualFoldASCII(kLow, "sec-ch-ua") || httpHasPrefixFold(kLow, "sec-ch-ua-"):
		c.hasSecCH = true
	case svecBytesEqualFoldASCII(kLow, "host") || svecBytesEqualFoldASCII(kLow, ":authority"):
		c.captureHost(value)
	case svecBytesEqualFoldASCII(kLow, "authorization"):
		c.captureAuthorizationHeader(value)
	case svecBytesEqualFoldASCII(kLow, "cookie"):
		c.captureCookieHeader(value)
	default:
		if c.lex.IsMethodOverrideHeader(kLow) {
			c.captureMethodOverride(value)
		}
		if c.lex.IsAuthHeader(kLow) {
			if len(value) == 0 {
				c.authPresence = max(c.authPresence, float32(.35))
			} else {
				c.captureCredentialCandidate(value, 4, .90)
			}
		}
	}
}

func (c *svecCollector) captureCredentialCandidate(cred []byte, prio uint8, presence float32) {
	if len(cred) == 0 {
		if presence > .35 {
			presence = .35
		}
		if presence > c.authPresence {
			c.authPresence = presence
		}
		return
	}
	if c.lex.IsGarbageCredential(cred) {
		if presence > .35 {
			presence = .35
		}
		if presence > c.authPresence {
			c.authPresence = presence
		}
		return
	}
	c.captureSessionCredential(cred, prio, presence)
}

func (c *svecCollector) captureAuthorizationHeader(value []byte) {
	v := trimASCIISpaceBytes(value)
	if len(v) == 0 {
		c.authPresence = max(c.authPresence, float32(.75))
		return
	}
	if httpHasPrefixFold(v, "bearer ") {
		c.captureCredentialCandidate(trimASCIISpaceBytes(v[7:]), 5, 1.0)
		return
	}
	if httpHasPrefixFold(v, "jwt ") {
		c.captureCredentialCandidate(trimASCIISpaceBytes(v[4:]), 5, 1.0)
		return
	}
	if httpHasPrefixFold(v, "token ") {
		c.captureCredentialCandidate(trimASCIISpaceBytes(v[6:]), 5, 1.0)
		return
	}
	if httpHasPrefixFold(v, "basic ") {
		c.captureCredentialCandidate(trimASCIISpaceBytes(v[6:]), 3, .75)
		return
	}
	if httpHasPrefixFold(v, "digest ") {
		c.captureCredentialCandidate(trimASCIISpaceBytes(v[7:]), 3, .75)
		return
	}
	c.captureCredentialCandidate(v, 3, .75)
}

func (c *svecCollector) captureSessionCredential(cred []byte, prio uint8, presence float32) {
	if c == nil || len(cred) == 0 {
		return
	}
	if presence > c.authPresence {
		c.authPresence = presence
	}
	quality := svecTokenQuality(cred)
	if c.hasSession {
		if prio < c.sessionPrio {
			return
		}
		if prio == c.sessionPrio && quality <= c.sessionQuality {
			return
		}
	}
	c.sessionPrio = prio
	c.sessionQuality = quality
	c.sessionHash = svecKeyedHash64(c.salt, svecDomainSession, cred)
	c.hasSession = true
}

func (c *svecCollector) captureTrustedSession(cred []byte, prio uint8, presence float32) {
	if c == nil || len(cred) == 0 {
		return
	}
	if presence > c.authPresence {
		c.authPresence = presence
	}
	c.sessionPrio = prio
	c.sessionQuality = svecTokenQuality(cred)
	c.sessionHash = svecKeyedHash64(c.salt, svecDomainSession, cred)
	c.hasSession = true
}

func (c *svecCollector) captureCookieHeader(value []byte) {
	any := false
	rest := value
	for len(rest) > 0 {
		for len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t' || rest[0] == ';') {
			rest = rest[1:]
		}
		if len(rest) == 0 {
			break
		}
		semi := len(rest)
		for i := 0; i < len(rest); i++ {
			if rest[i] == ';' {
				semi = i
				break
			}
		}
		pair := rest[:semi]
		rest = rest[min(len(rest), semi+1):]
		eq := -1
		for i := 0; i < len(pair); i++ {
			if pair[i] == '=' {
				eq = i
				break
			}
		}
		if eq <= 0 {
			continue
		}
		any = true
		c.cookieCount++
		name := trimASCIISpaceBytes(pair[:eq])
		val := trimASCIISpaceBytes(pair[eq+1:])
		if len(name) == 0 || len(val) == 0 {
			continue
		}
		if c.lex.IsNonSessionCookie(name) {
			continue
		}
		if c.lex.IsSessionCookie(name) {
			if !c.lex.IsGarbageCredential(val) && len(val) >= 10 && svecTokenQuality(val) >= .45 {
				c.captureSessionCredential(val, 2, .60)
			}
			continue
		}
		// Unknown custom cookie names require a long high-quality token.
		if !c.lex.IsGarbageCredential(val) && len(val) >= 16 && svecTokenQuality(val) >= .68 {
			c.captureSessionCredential(val, 1, .60)
		}
	}
	if any && c.hasSession {
		c.hasCookieValue = true
	}
}

func (c *svecCollector) observeProxyClientAddr(kLow, value []byte) {
	var prio uint8
	var tok []byte
	switch {
	case asciiEqualFoldLowerBytes(kLow, "cf-connecting-ip"):
		prio, tok = 5, svecFirstCommaToken(value)
	case asciiEqualFoldLowerBytes(kLow, "true-client-ip"):
		prio, tok = 4, svecFirstCommaToken(value)
	case asciiEqualFoldLowerBytes(kLow, "x-real-ip"):
		prio, tok = 3, svecFirstCommaToken(value)
	case asciiEqualFoldLowerBytes(kLow, "x-client-ip"):
		prio, tok = 2, svecFirstCommaToken(value)
	case asciiEqualFoldLowerBytes(kLow, "x-forwarded-for"):
		prio, tok = 1, svecFirstCommaToken(value)
	case asciiEqualFoldLowerBytes(kLow, "forwarded"):
		prio, tok = 1, svecForwardedForToken(value)
	default:
		return
	}
	if prio == 0 {
		return
	}
	if prio < c.proxyClientAddrPrio || (prio == c.proxyClientAddrPrio && c.proxyClientAddr.IsValid()) {
		return
	}
	addr, ok := svecParseAddrToken(tok)
	if !ok {
		return
	}
	c.proxyClientAddr = addr
	c.proxyClientAddrPrio = prio
}

func svecFirstCommaToken(value []byte) []byte {
	if i := indexByteSlice(value, ','); i >= 0 {
		value = value[:i]
	}
	return trimASCIISpaceBytes(value)
}

func svecForwardedForToken(value []byte) []byte {
	// Find the first case-insensitive "for=" parameter and take its value.
	for i := 0; i+4 <= len(value); i++ {
		if !asciiEqualFoldLowerBytes(value[i:i+4], "for=") {
			continue
		}
		if i > 0 && value[i-1] != ';' && value[i-1] != ',' && value[i-1] != ' ' && value[i-1] != '\t' {
			continue
		}
		v := value[i+4:]
		if j := indexByteSliceAny(v, ';', ','); j >= 0 {
			v = v[:j]
		}
		return trimASCIISpaceBytes(v)
	}
	return nil
}

func indexByteSlice(b []byte, c byte) int {
	for i := 0; i < len(b); i++ {
		if b[i] == c {
			return i
		}
	}
	return -1
}

func indexByteSliceAny(b []byte, c1, c2 byte) int {
	for i := 0; i < len(b); i++ {
		if b[i] == c1 || b[i] == c2 {
			return i
		}
	}
	return -1
}

func svecParseAddrToken(raw []byte) (netip.Addr, bool) {
	v := trimASCIISpaceBytes(raw)
	for len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
		v = trimASCIISpaceBytes(v[1 : len(v)-1])
	}
	if len(v) == 0 {
		return netip.Addr{}, false
	}
	candidate := v
	if v[0] == '[' {
		end := indexByteSlice(v, ']')
		if end < 2 {
			return netip.Addr{}, false
		}
		candidate = v[1:end]
	} else {
		colons := 0
		last := -1
		for i := 0; i < len(v); i++ {
			if v[i] == ':' {
				colons++
				last = i
			}
		}
		if colons == 1 {
			candidate = v[:last]
		}
	}
	if len(candidate) == 0 {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(unsafe.String(unsafe.SliceData(candidate), len(candidate)))
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func svecAddrIsPublic(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	return !addr.IsLoopback() && !addr.IsPrivate() && !addr.IsLinkLocalUnicast() &&
		!addr.IsUnspecified() && !addr.IsMulticast()
}

func (c *svecCollector) effectiveClientAddr(meta ObserveMeta) netip.Addr {
	if svecAddrIsPublic(meta.ClientAddr) {
		return meta.ClientAddr
	}
	if meta.TrustProxyHeaders && c != nil && c.proxyClientAddr.IsValid() {
		return c.proxyClientAddr
	}
	return meta.ClientAddr
}

func svecContainerScore(loc ParamLocation, container uint8, depth int) float32 {
	if loc == LocQuery {
		return .25
	}
	if loc != LocBody {
		return 0
	}
	switch container {
	case httpForm:
		return .40
	case httpJSON:
		if depth > 1 {
			return .85
		}
		return .60
	case httpRPC, httpMultipart:
		return 1.0
	default:
		if depth > 1 {
			return .85
		}
		return .60
	}
}

func svecFastPurityHint(raw []byte) float32 {
	n := len(raw)
	if n == 0 {
		return 0
	}
	if n <= 32 {
		return max(svecNumericPurity(raw), max(svecAlphaIdentPurity(raw), svecHashLike(raw)))
	}
	c := raw[0]
	if c == '-' || c == '+' || (c >= '0' && c <= '9') {
		limit := min(n, 16)
		digits, dots := 0, 0
		for i := 0; i < limit; i++ {
			b := raw[i]
			if b >= '0' && b <= '9' {
				digits++
			} else if (b == '-' || b == '+') && i == 0 {
				// sign
			} else if b == '.' && dots == 0 {
				dots++
			} else {
				return .15
			}
		}
		if digits > 0 {
			return .90
		}
	}
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' {
		limit := min(n, 16)
		valid := 0
		for i := 0; i < limit; i++ {
			b := raw[i]
			if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-' || b == '.' {
				valid++
			}
		}
		if valid == limit {
			return .78
		}
	}
	if n == 36 && raw[8] == '-' && raw[13] == '-' && raw[18] == '-' && raw[23] == '-' {
		return .95
	}
	if n >= 16 && n <= 128 {
		limit := min(n, 12)
		hex := true
		for i := 0; i < limit; i++ {
			if unhex(raw[i]) < 0 {
				hex = false
				break
			}
		}
		if hex {
			return .85
		}
	}
	return 0
}

func svecLocRoleByIndex(idx uint8) float32 {
	switch idx {
	case 0:
		return .20
	case 1:
		return .40
	case 2:
		return .60
	case 3:
		return .80
	case 4:
		return 1.0
	default:
		return 0
	}
}

func (c *svecCollector) addParam(index int, loc ParamLocation, name string, raw []byte, container uint8, depth int, hppJoined bool) {
	if c == nil {
		return
	}
	if c.lex == nil {
		c.lex = DefaultStateExtractLexicon()
	}
	dataPlane := loc == LocPath || loc == LocQuery || loc == LocBody
	if dataPlane && !hppJoined {
		c.endpointParamCount++
		svecProjectParam(c.s2[:], svecDomainEndpointPrm, svecLocIndex(loc), container, name, .65)
		switch container {
		case httpForm:
			svecProjectStringToken(c.s2[:], svecDomainEndpointPrm, "{c:form}", .35)
		case httpJSON:
			svecProjectStringToken(c.s2[:], svecDomainEndpointPrm, "{c:json}", .35)
		case httpRPC:
			svecProjectStringToken(c.s2[:], svecDomainEndpointPrm, "{c:rpc}", .35)
		case httpMultipart:
			svecProjectStringToken(c.s2[:], svecDomainEndpointPrm, "{c:multipart}", .35)
		}
	}
	if hppJoined {
		c.hasHPPJoined = true
	}
	ambient := loc == LocCookie || (loc == LocHeader && c.lex.IsBoilerplateHeader(name))
	credential := false
	if loc == LocCookie {
		credential = c.lex.IsSessionCookie(stringBytesView(name)) || c.lex.IsAuthField(name)
	} else if loc == LocHeader && ambient {
		credential = c.lex.IsAuthField(name) || svecLowerStringEqual(name, "cookie")
	}
	f := svecFieldSummary{
		index:      index,
		slotIdx:    index,
		locIndex:   svecLocIndex(loc),
		container:  container,
		depth:      depth,
		eligible:   true,
		ambient:    ambient,
		credential: credential,
		purityHint: svecFastPurityHint(raw),
		fieldID:    svecPublicFieldID(loc, name),
		raw:        raw,
	}
	if index == len(c.fields) {
		c.fields = append(c.fields, f)
	} else if index < len(c.fields) {
		c.fields[index] = f
	} else {
		for len(c.fields) < index {
			c.fields = append(c.fields, svecFieldSummary{})
		}
		c.fields = append(c.fields, f)
	}
	score := svecContainerScore(loc, container, depth)
	if score > c.containerMax {
		c.containerMax = score
	}
	if loc == LocBody {
		c.hasBody = true
		if container == httpRPC {
			c.hasRPC = true
		}
	}
	if dataPlane && !hppJoined && (loc == LocQuery || loc == LocBody) {
		if prio := c.lex.ClassifyPrimaryIDKey(name); prio != 0 {
			if v, ok := svecParseInt64Digits(raw); ok {
				c.capturePrimaryIntID(v, prio, false, true, false)
			}
		}
	}
	if dataPlane {
		if !hppJoined && (svecUUIDLike(raw) || len(raw) >= 16 && len(raw) <= 64 && svecIsHexBytes(raw)) {
			c.paramOpaque = true
		}
		if !c.bizAuthField && c.lex.IsAuthField(name) {
			c.bizAuthField = true
		}
		if !c.bizContentField && c.lex.IsContentField(name) {
			c.bizContentField = true
		}
	}
}

func (c *svecCollector) onOmittedParam(loc ParamLocation) {
	if c == nil {
		return
	}
	c.omittedParams++
	c.endpointParamCount++
}

func (c *svecCollector) moveField(from, to int) {
	if c == nil || from < 0 || from >= len(c.fields) || to < 0 || to >= len(c.fields) || to > from {
		return
	}
	last := c.fields[from]
	copy(c.fields[to+1:from+1], c.fields[to:from])
	c.fields[to] = last
	for i := to; i <= from; i++ {
		c.fields[i].index = i
		c.fields[i].slotIdx = i
	}
}

func svecProjectTLS(block []float32, t *TLSInfo, weight float32) {
	if t == nil || !t.Present {
		return
	}
	h := svecSketchSeed ^ svecDomainClientTLS
	h = (h ^ uint64(uint16(t.Version))) * 0x100000001b3
	h = (h ^ uint64(uint16(t.Version>>8))) * 0x100000001b3
	bucket := uint64(0)
	if t.CipherCount > 0 {
		bucket = uint64(t.CipherCount/4 + 1)
		if bucket > 7 {
			bucket = 7
		}
	}
	h = (h ^ bucket) * 0x100000001b3
	if t.HasGREASE {
		h = (h ^ 1) * 0x100000001b3
	}
	h = svecHashStringUpdate(h, t.ALPN)
	svecProjectHashed(block, h, weight)
}

func svecEndpointContains(ep []byte, kw string) bool {
	return asciiContainsFold(ep, kw)
}

func svecBizAuthSensitive(lex *StateExtractLexicon, ep []byte, fieldFlag bool, authPresence float32) float32 {
	if lex == nil {
		lex = DefaultStateExtractLexicon()
	}
	score := authPresence * .45
	if fieldFlag {
		score = max(score, float32(.82))
	}
	for _, kw := range lex.AuthPathTokens {
		if svecEndpointContains(ep, kw) {
			w := float32(.55)
			switch {
			case lex.authPathStrong.ContainsFoldString(kw):
				w = .85
			case lex.authPathAdmin.ContainsFoldString(kw):
				w = .78
			case lex.authPathMedium.ContainsFoldString(kw):
				w = .70
			}
			if w > score {
				score = w
			}
		}
	}
	return svecClamp01f(score)
}

func svecBizContentIO(lex *StateExtractLexicon, ep []byte, containerMax float32, fieldFlag bool, stats *HTTPScanStats) float32 {
	if lex == nil {
		lex = DefaultStateExtractLexicon()
	}
	score := containerMax * .55
	if fieldFlag {
		score = max(score, float32(.68))
	}
	for _, kw := range lex.ContentPathTokens {
		if svecEndpointContains(ep, kw) {
			w := float32(.65)
			switch {
			case lex.contentPathStrong.ContainsFoldString(kw):
				w = .80
			case lex.contentPathMedium.ContainsFoldString(kw):
				w = .75
			}
			if w > score {
				score = w
			}
		}
	}
	if stats != nil {
		if stats.ProtocolBytes > 0 {
			score = max(score, svecClamp01(math.Log1p(float64(stats.PayloadBytes))/math.Log1p(65536))*.45)
		}
		if stats.SerializedContent != 0 || stats.ProtobufPart || stats.MediaBytes > 0 {
			score = max(score, .85)
		}
	}
	return svecClamp01f(score)
}

// Compatibility wrappers keep older internal callers compiling on top of the
// precompiled lexicon.
func svecUAScore(ua []byte) (browser bool, automation float32, core string) {
	return DefaultStateExtractLexicon().UAScore(ua)
}

func svecCookieSessionName(name []byte) bool {
	return DefaultStateExtractLexicon().IsSessionCookie(name)
}

func svecHeaderBoilerplate(name string) bool {
	return DefaultStateExtractLexicon().IsBoilerplateHeader(name)
}

func svecAuthFieldName(name string) bool {
	return DefaultStateExtractLexicon().IsAuthField(name)
}

func svecContentFieldName(name string) bool {
	return DefaultStateExtractLexicon().IsContentField(name)
}

func svecPrimaryIDKey(name string) bool {
	return DefaultStateExtractLexicon().ClassifyPrimaryIDKey(name) != 0
}
