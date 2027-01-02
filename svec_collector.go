// Copyright (c) 2026 yaklang.io
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Yaklang-Commercial

package secvec

import (
	"math"
	"net/netip"
	"unsafe"
)

func svecBytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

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
	hasRawMask bool
	hasVec     bool
	purityHint float32
	vecPurity  float32
	rankHint   float32
	fieldID    uint32
	rawMask    [4]uint64
	vecProse   float32
	vecLenLog  float32
	vecEnt     float32
	vecEntJump float32
	vecSym     float32
	vecQuote   float32
	vecBracket float32
	vecNestEnc float32
	vecURLEnc  float32
	vecUniEsc  float32
	vecPacker  float32
	vecMaxAtk  float32
	vecGenre   [4]float32
	vecTrans   [8]float32
	vecSketch  [12]float32
	raw        []byte
}

// ==================== Zero-pointer worker cache ====================

const (
	svecRouteFlagStaticExt uint8 = 1 << iota
	svecRouteFlagPostRead
	svecRouteFlagBulkExport
	svecRouteFlagCollectionList
)

const (
	svecParamFlagAmbient uint8 = 1 << iota
	svecParamFlagCredential
	svecParamFlagAuthField
	svecParamFlagContentField
)

type svecRouteCacheEntry struct {
	ep              [80]byte
	epHash          uint64
	epLen           uint8
	flags           uint8
	authPathPeak    float32
	contentPathPeak float32
}

type svecParamNameCacheEntry struct {
	name          [32]byte
	hash          uint64
	nameLen       uint8
	locIndex      uint8
	primaryIDPrio uint8
	flags         uint8
	fieldID       uint32
	prmProj       [5]svecProjSlot
}

type svecUACacheEntry struct {
	hash    uint64
	uaLen   uint8
	browser bool
	coreID  uint8
	auto    float32
	raw     [160]byte
}

type svecSaltSeeds struct {
	initialized  bool
	salt         [32]byte
	seedIP       uint64
	seedSubnet   uint64
	seedSession  uint64
	seedFocusVal uint64
}

// svecWorkerCache contains persistent per-worker caches. It intentionally
// holds zero Go pointers so it can live inside reusable worker storage without
// retaining request strings, slices, maps or netip.Addr values.
type svecWorkerCache struct {
	lexID uint64

	route [64]svecRouteCacheEntry
	param [32]svecParamNameCacheEntry
	ua    [4]svecUACacheEntry

	seeds svecSaltSeeds

	hasLastAddr bool
	lastAddrIs4 bool
	lastAddr16  [16]byte
	lastNetKey  uint64
}

var svecUACoreProj [12]svecProjSlot
var svecContainerProj [5]svecProjSlot

func init() {
	cores := [...]string{
		"headless", "edge", "chrome", "firefox", "safari", "mozilla",
		"scanner", "aiagent", "sdk", "bot", "other",
	}
	for i, core := range cores {
		svecUACoreProj[i+1] = makeSVecProjSlotString(svecDomainClientUA, core)
	}
	svecContainerProj[httpForm] = makeSVecProjSlotString(svecDomainEndpointPrm, "{c:form}")
	svecContainerProj[httpJSON] = makeSVecProjSlotString(svecDomainEndpointPrm, "{c:json}")
	svecContainerProj[httpRPC] = makeSVecProjSlotString(svecDomainEndpointPrm, "{c:rpc}")
	svecContainerProj[httpMultipart] = makeSVecProjSlotString(svecDomainEndpointPrm, "{c:multipart}")
}

func svecUACoreID(core string) uint8 {
	switch core {
	case "headless":
		return 1
	case "edge":
		return 2
	case "chrome":
		return 3
	case "firefox":
		return 4
	case "safari":
		return 5
	case "mozilla":
		return 6
	case "scanner":
		return 7
	case "aiagent":
		return 8
	case "sdk":
		return 9
	case "bot":
		return 10
	case "other":
		return 11
	default:
		return 0
	}
}

// svecRequestState holds all per-request collector fields that are reset at
// the start of every observation. Buffers and field storage live on the
// enclosing collector so they are reused without per-request clearing.
type svecRequestState struct {
	salt [32]byte
	lex  *StateExtractLexicon

	s1 [8]float32
	s2 [8]float32

	prevBiProj svecProjSlot
	hasPrevHdr bool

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

	hostLen uint8
	overLen uint8
	overCls uint8

	methodClass   uint8
	routeInited   bool
	routeFinished bool
	epRouteHash   uint64

	hasHPPJoined    bool
	omittedParams   int
	focusSuspicious bool

	pathDynInt     bool
	pathDynUUID    bool
	pathDynHex     bool
	hasDynPath     bool
	pathLeafKind   svecPathKind
	pathMaskLo     uint64
	lastDynPathSeg []byte
	lastDynPathIdx int
	s4GenreMax     [4]float32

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
	payloadBytes       int
}

// svecCollector is an inline value-type side-car on the HTTP workspace and
// the shared payload observation builder. It has no per-request heap state
// when warmed and is only touched when state collection is enabled.
type svecCollector struct {
	// Active flag is deliberately kept in the workspace; collector itself is
	// inert unless its owner links it through httpRegionBudget.svec.
	fields []svecFieldSummary
	cache  *svecWorkerCache

	hostBuf [128]byte
	overBuf [16]byte

	svecRequestState
}

func (c *svecCollector) begin(meta ObserveMeta) {
	c.beginWithCache(meta, nil)
}

func (c *svecCollector) beginWithCache(meta ObserveMeta, cache *svecWorkerCache) {
	if c == nil {
		return
	}
	fields := c.fields
	c.svecRequestState = svecRequestState{}
	c.salt = meta.TenantSalt
	c.lex = meta.Lexicon
	if c.lex == nil {
		c.lex = DefaultStateExtractLexicon()
	}
	c.trustProxyHeaders = meta.TrustProxyHeaders
	c.fields = fields[:0]
	c.cache = cache
	if cache != nil {
		if cache.lexID != c.lex.id {
			*cache = svecWorkerCache{lexID: c.lex.id}
		}
		c.ensureSaltSeeds(c.salt)
	}
	if len(meta.SessionKey) > 0 {
		c.captureTrustedSession(meta.SessionKey, 6, 1.0)
	}
}

func (c *svecCollector) ensureSaltSeeds(salt [32]byte) *svecSaltSeeds {
	if c == nil || c.cache == nil {
		return nil
	}
	seeds := &c.cache.seeds
	if !seeds.initialized || seeds.salt != salt {
		*seeds = svecSaltSeeds{
			initialized:  true,
			salt:         salt,
			seedIP:       svecKeyedSeed(salt, svecDomainIP),
			seedSubnet:   svecKeyedSeed(salt, svecDomainSubnet),
			seedSession:  svecKeyedSeed(salt, svecDomainSession),
			seedFocusVal: svecKeyedSeed(salt, svecDomainFocusVal),
		}
		c.cache.hasLastAddr = false
	}
	return seeds
}

func (c *svecCollector) sessionHashFor(cred []byte) uint64 {
	if seeds := c.ensureSaltSeeds(c.salt); seeds != nil {
		return svecKeyedHashWithSeed(seeds.seedSession, cred)
	}
	return svecKeyedHash64(c.salt, svecDomainSession, cred)
}

func (c *svecCollector) focusValHashFor(data []byte) uint32 {
	if seeds := c.ensureSaltSeeds(c.salt); seeds != nil {
		h := svecKeyedHashWithSeed(seeds.seedFocusVal, data)
		return uint32(h ^ (h >> 32))
	}
	return svecKeyedHash32(c.salt, svecDomainFocusVal, data)
}

// releaseRaw drops all input-buffer references retained for focus election.
func (c *svecCollector) releaseRaw() {
	if c == nil {
		return
	}
	c.lastDynPathSeg = nil
	for i := range c.fields {
		c.fields[i].raw = nil
	}
	c.fields = c.fields[:0]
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
	c.addHeaderKey(0, kLow, value)
}

func (c *svecCollector) applyProxyHeaderPrio(proxyPrio uint8, kLow, value []byte) {
	c.proxyHeaders++
	hops := 1
	for _, b := range value {
		if b == ',' {
			hops++
		}
	}
	c.xffHops += hops
	if !c.trustProxyHeaders {
		return
	}
	if proxyPrio == 0 {
		c.observeProxyClientAddr(kLow, value)
		return
	}
	var prio uint8
	var tok []byte
	if proxyPrio == 6 {
		prio, tok = 1, svecForwardedForToken(value)
	} else {
		prio, tok = proxyPrio, svecFirstCommaToken(value)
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

func (c *svecCollector) applyProxyHeader(kLow, value []byte) {
	c.applyProxyHeaderPrio(0, kLow, value)
}

func (c *svecCollector) dispatchHeaderRole(role uint8, isMethodOverride, isAuthHeader bool, value []byte) {
	switch role {
	case svecHeaderRoleUA:
		c.captureUA(value)
	case svecHeaderRoleAccept:
		c.hasAccept = true
	case svecHeaderRoleAcceptLang:
		c.hasAcceptLang = true
	case svecHeaderRoleSecFetch:
		c.hasSecFetch = true
	case svecHeaderRoleSecCH:
		c.hasSecCH = true
	case svecHeaderRoleHost:
		c.captureHost(value)
	case svecHeaderRoleAuth:
		c.captureAuthorizationHeader(value)
	case svecHeaderRoleCookie:
		c.captureCookieHeader(value)
	default:
		if isMethodOverride {
			c.captureMethodOverride(value)
		}
		if isAuthHeader {
			if len(value) == 0 {
				c.authPresence = max(c.authPresence, float32(.35))
			} else {
				c.captureCredentialCandidate(value, 4, .90)
			}
		}
	}
}

func (c *svecCollector) addHeaderKey(keyID uint16, kLow, value []byte) {
	if c == nil {
		return
	}
	if c.lex == nil {
		c.lex = DefaultStateExtractLexicon()
	}
	if keyID > 0 && int(keyID) < len(c.lex.compiledHeaders) {
		meta := &c.lex.compiledHeaders[keyID]
		if meta.isProxy {
			c.applyProxyHeaderPrio(meta.proxyPrio, kLow, value)
		}
		if meta.isInfraTrace {
			return
		}
		c.hdrCount++
		applySVecProjSlot(&c.s1, meta.hdrProj, .8)
		if c.hasPrevHdr {
			applySVecProjSlot(&c.s1, c.prevBiProj, 1.2)
			applySVecProjSlot(&c.s1, meta.biCurProj, 1.2)
		}
		c.prevBiProj = meta.biPrevProj
		c.hasPrevHdr = true
		c.dispatchHeaderRole(meta.role, meta.isMethodOverride, meta.isAuthHeader, value)
		return
	}
	// Proxy headers are always inspected for hop anomaly and trusted-client
	// extraction before CDN/gateway trace stripping.
	if c.lex.IsProxyHeader(kLow) {
		c.applyProxyHeader(kLow, value)
	}
	// CDN / service-mesh / gateway trace headers never shape the portable
	// client-stack subspace or its adjacent-header bigrams.
	if c.lex.IsInfraTraceHeader(kLow) {
		return
	}
	c.hdrCount++
	hdrProj := makeSVecProjSlot(svecDomainClientHeader, kLow)
	biCurProj := makeSVecProjSlot(svecDomainClientBigram^0x94d049bb133111eb, kLow)
	biPrevProj := makeSVecProjSlot(svecDomainClientBigram, kLow[:min(len(kLow), 48)])
	applySVecProjSlot(&c.s1, hdrProj, .8)
	if c.hasPrevHdr {
		applySVecProjSlot(&c.s1, c.prevBiProj, 1.2)
		applySVecProjSlot(&c.s1, biCurProj, 1.2)
	}
	c.prevBiProj = biPrevProj
	c.hasPrevHdr = len(kLow) > 0
	role := svecHeaderRoleOf(kLow)
	isMethodOverride := role == svecHeaderRoleOrdinary && c.lex.IsMethodOverrideHeader(kLow)
	isAuthHeader := role == svecHeaderRoleOrdinary && c.lex.IsAuthHeader(kLow)
	c.dispatchHeaderRole(role, isMethodOverride, isAuthHeader, value)
}

func (c *svecCollector) uaScoreCached(value []byte) (bool, float32, uint8) {
	if c.cache != nil && len(value) > 0 && len(value) <= 160 {
		h := svecHashUpdate(svecSketchSeed, value)
		slot := &c.cache.ua[h&3]
		if slot.hash == h && int(slot.uaLen) == len(value) && svecBytesEqual(slot.raw[:len(value)], value) {
			return slot.browser, slot.auto, slot.coreID
		}
		browser, auto, core := c.lex.UAScore(value)
		coreID := svecUACoreID(core)
		*slot = svecUACacheEntry{
			hash:    h,
			uaLen:   uint8(len(value)),
			browser: browser,
			coreID:  coreID,
			auto:    auto,
		}
		copy(slot.raw[:], value)
		return browser, auto, coreID
	}
	browser, auto, core := c.lex.UAScore(value)
	return browser, auto, svecUACoreID(core)
}

func (c *svecCollector) captureUA(value []byte) {
	c.hasUA = true
	browser, auto, coreID := c.uaScoreCached(value)
	c.uaBrowser = browser
	if auto > c.uaAutomation {
		c.uaAutomation = auto
	}
	if coreID != 0 {
		applySVecProjSlot(&c.s1, svecUACoreProj[coreID], 1.0)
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
	c.captureSessionCredentialWithQuality(cred, prio, presence, svecTokenQuality(cred))
}

func (c *svecCollector) captureSessionCredentialWithQuality(cred []byte, prio uint8, presence, quality float32) {
	if c == nil || len(cred) == 0 {
		return
	}
	if presence > c.authPresence {
		c.authPresence = presence
	}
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
	c.sessionHash = c.sessionHashFor(cred)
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
	c.sessionHash = c.sessionHashFor(cred)
	c.hasSession = true
}

func (c *svecCollector) observeCookiePair(name, val []byte) {
	if c == nil {
		return
	}
	if c.lex == nil {
		c.lex = DefaultStateExtractLexicon()
	}
	name = trimASCIISpaceBytes(name)
	val = trimASCIISpaceBytes(val)
	c.cookieCount++
	if len(name) == 0 || len(val) == 0 {
		return
	}
	if c.lex.IsNonSessionCookie(name) {
		return
	}
	if c.lex.IsSessionCookie(name) {
		if !c.lex.IsGarbageCredential(val) && len(val) >= 10 {
			if q, ok := svecTokenQualityMin(val, .45); ok {
				c.captureSessionCredentialWithQuality(val, 2, .60, q)
			}
		}
		if c.hasSession {
			c.hasCookieValue = true
		}
		return
	}
	// Unknown custom cookie names require a long high-quality token.
	if !c.lex.IsGarbageCredential(val) && len(val) >= 16 {
		if q, ok := svecTokenQualityMin(val, .68); ok {
			c.captureSessionCredentialWithQuality(val, 1, .60, q)
		}
	}
	if c.hasSession {
		c.hasCookieValue = true
	}
}

func (c *svecCollector) captureCookieHeader(value []byte) {
	if len(value) == 0 {
		return
	}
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
		c.observeCookiePair(pair[:eq], pair[eq+1:])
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

func (c *svecCollector) sourceNetKey(salt [32]byte, addr netip.Addr) uint64 {
	if c == nil || c.cache == nil {
		return svecSourceNetKey(salt, addr)
	}
	seeds := c.ensureSaltSeeds(salt)
	if seeds == nil {
		return svecSourceNetKey(salt, addr)
	}
	if !addr.IsValid() {
		return 0
	}
	unmapped := addr.Unmap()
	is4 := unmapped.Is4()
	a16 := unmapped.As16()
	if c.cache.hasLastAddr && c.cache.lastAddrIs4 == is4 && c.cache.lastAddr16 == a16 {
		return c.cache.lastNetKey
	}
	var key uint64
	if is4 {
		a := unmapped.As4()
		var pref [4]byte
		pref[0], pref[1], pref[2] = a[0], a[1], a[2]
		hi := svecKeyedHashWithSeed(seeds.seedIP, a[:])
		lo := svecKeyedHashWithSeed(seeds.seedSubnet, pref[:])
		key = uint64(uint32(hi^(hi>>32)))<<stateEnvIPHashShift | uint64(uint32(lo^(lo>>32)))
	} else {
		var pref [16]byte
		copy(pref[:6], a16[:6])
		hi := svecKeyedHashWithSeed(seeds.seedIP, a16[:])
		lo := svecKeyedHashWithSeed(seeds.seedSubnet, pref[:])
		key = uint64(uint32(hi^(hi>>32)))<<stateEnvIPHashShift | uint64(uint32(lo^(lo>>32)))
	}
	c.cache.hasLastAddr = true
	c.cache.lastAddrIs4 = is4
	c.cache.lastAddr16 = a16
	c.cache.lastNetKey = key
	return key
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

func svecRouteHasStaticAssetExt(ep []byte, lex *StateExtractLexicon) bool {
	if len(ep) == 0 {
		return false
	}
	last := len(ep)
	for i := len(ep) - 1; i >= 0; i-- {
		if ep[i] == '/' {
			last = i
			break
		}
	}
	return lex.HasStaticAssetExt(ep[last:])
}

func svecAuthPathPeak(lex *StateExtractLexicon, ep []byte) float32 {
	if lex == nil {
		lex = DefaultStateExtractLexicon()
	}
	var peak float32
	for _, kw := range lex.AuthPathTokens {
		if !svecEndpointContains(ep, kw) {
			continue
		}
		w := float32(.55)
		switch {
		case lex.authPathStrong.ContainsFoldString(kw):
			w = .85
		case lex.authPathAdmin.ContainsFoldString(kw):
			w = .78
		case lex.authPathMedium.ContainsFoldString(kw):
			w = .70
		}
		if w > peak {
			peak = w
		}
	}
	return peak
}

func svecContentPathPeak(lex *StateExtractLexicon, ep []byte) float32 {
	if lex == nil {
		lex = DefaultStateExtractLexicon()
	}
	var peak float32
	for _, kw := range lex.ContentPathTokens {
		if !svecEndpointContains(ep, kw) {
			continue
		}
		w := float32(.65)
		switch {
		case lex.contentPathStrong.ContainsFoldString(kw):
			w = .80
		case lex.contentPathMedium.ContainsFoldString(kw):
			w = .75
		}
		if w > peak {
			peak = w
		}
	}
	return peak
}

func (c *svecCollector) routeCacheFor(ep []byte) *svecRouteCacheEntry {
	if c == nil || c.cache == nil || len(ep) > 80 {
		return nil
	}
	var epHash uint64
	if c.routeFinished {
		epHash = c.epRouteHash
	} else {
		epHash = svecRouteEndpointHash(ep)
	}
	slot := &c.cache.route[epHash&63]
	n := len(ep)
	if slot.epHash == epHash && int(slot.epLen) == n && svecBytesEqual(slot.ep[:n], ep) {
		return slot
	}
	*slot = svecRouteCacheEntry{epHash: epHash, epLen: uint8(n)}
	copy(slot.ep[:n], ep)
	lex := c.lex
	if lex == nil {
		lex = DefaultStateExtractLexicon()
	}
	var flags uint8
	if svecRouteHasStaticAssetExt(ep, lex) {
		flags |= svecRouteFlagStaticExt
	}
	if lex.IsPostReadEndpoint(ep) {
		flags |= svecRouteFlagPostRead
	}
	if lex.IsBulkExportEndpoint(ep) {
		flags |= svecRouteFlagBulkExport
	}
	if lex.IsCollectionListEndpoint(ep) {
		flags |= svecRouteFlagCollectionList
	}
	slot.flags = flags
	slot.authPathPeak = svecAuthPathPeak(lex, ep)
	slot.contentPathPeak = svecContentPathPeak(lex, ep)
	return slot
}

func makeSVecParamProjSlot(locIdx, container uint8, name string) svecProjSlot {
	h := svecSketchSeed ^ svecDomainEndpointPrm ^ uint64(len(name)+2)*0x9e3779b97f4a7c15
	h = (h ^ uint64(locIdx)) * 0x100000001b3
	h = (h ^ uint64(container)) * 0x100000001b3
	h = svecHashLowerStringUpdate(h, name)
	return svecProjSlotFromHash(h)
}

func svecParamCacheHash(locIdx uint8, name string) uint64 {
	h := svecSketchSeed ^ svecDomainField ^ uint64(locIdx)*0x9e3779b97f4a7c15
	return svecHashStringUpdate(h, name)
}

func (c *svecCollector) paramCacheEntry(locIdx uint8, loc ParamLocation, name string) *svecParamNameCacheEntry {
	if c == nil || c.cache == nil || len(name) > 32 {
		return nil
	}
	lex := c.lex
	if lex == nil {
		lex = DefaultStateExtractLexicon()
	}
	h := svecParamCacheHash(locIdx, name)
	slot := &c.cache.param[h&31]
	if slot.locIndex == locIdx && int(slot.nameLen) == len(name) && string(slot.name[:len(name)]) == name {
		return slot
	}
	*slot = svecParamNameCacheEntry{
		hash:     h,
		nameLen:  uint8(len(name)),
		locIndex: locIdx,
	}
	for i := 0; i < len(name); i++ {
		slot.name[i] = name[i]
	}
	slot.primaryIDPrio = lex.ClassifyPrimaryIDKey(name)
	var flags uint8
	ambient := loc == LocCookie || loc == LocHeader && lex.IsBoilerplateHeader(name)
	if ambient {
		flags |= svecParamFlagAmbient
	}
	credential := false
	if loc == LocCookie {
		credential = lex.IsSessionCookie(stringBytesView(name)) || lex.IsAuthField(name)
	} else if loc == LocHeader && ambient {
		credential = lex.IsAuthField(name) || svecLowerStringEqual(name, "cookie")
	}
	if credential {
		flags |= svecParamFlagCredential
	}
	if lex.IsAuthField(name) {
		flags |= svecParamFlagAuthField
	}
	if lex.IsContentField(name) {
		flags |= svecParamFlagContentField
	}
	slot.flags = flags
	slot.fieldID = svecPublicFieldID(loc, name)
	for ci := range slot.prmProj {
		slot.prmProj[ci] = makeSVecParamProjSlot(locIdx, uint8(ci), name)
	}
	return slot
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

func (c *svecCollector) addIneligibleSlot(index int) {
	if c == nil {
		return
	}
	f := svecFieldSummary{index: index, slotIdx: index, eligible: false}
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
}

func (c *svecCollector) addParam(index int, loc ParamLocation, name string, raw []byte, container uint8, depth int, hppJoined bool) {
	c.addParamWithFacts(index, loc, name, raw, container, depth, hppJoined, nil, nil, false)
}

func (c *svecCollector) addParamWithFacts(index int, loc ParamLocation, name string, raw []byte, container uint8, depth int, hppJoined bool, rawMask *[4]uint64, vec *PVec2x, fullSignal bool) {
	if c == nil {
		return
	}
	if c.lex == nil {
		c.lex = DefaultStateExtractLexicon()
	}
	locIdx := svecLocIndex(loc)
	dataPlane := loc == LocPath || loc == LocQuery || loc == LocBody
	entry := c.paramCacheEntry(locIdx, loc, name)
	if !(loc == LocHeader && svecLowerStringEqual(name, "host")) {
		c.payloadBytes += len(raw)
	}
	if dataPlane && !hppJoined {
		c.endpointParamCount++
		var proj svecProjSlot
		if entry != nil && int(container) < len(entry.prmProj) {
			proj = entry.prmProj[container]
		} else {
			proj = makeSVecParamProjSlot(locIdx, container, name)
		}
		applySVecProjSlot(&c.s2, proj, .65)
		if container >= httpForm && container <= httpMultipart {
			applySVecProjSlot(&c.s2, svecContainerProj[container], .35)
		}
	}
	if hppJoined {
		c.hasHPPJoined = true
	}
	var ambient, credential bool
	var primaryPrio uint8
	var fieldID uint32
	var authField, contentField bool
	if entry != nil {
		ambient = entry.flags&svecParamFlagAmbient != 0
		credential = entry.flags&svecParamFlagCredential != 0
		primaryPrio = entry.primaryIDPrio
		fieldID = entry.fieldID
		authField = entry.flags&svecParamFlagAuthField != 0
		contentField = entry.flags&svecParamFlagContentField != 0
	} else {
		ambient = loc == LocCookie || (loc == LocHeader && c.lex.IsBoilerplateHeader(name))
		if loc == LocCookie {
			credential = c.lex.IsSessionCookie(stringBytesView(name)) || c.lex.IsAuthField(name)
		} else if loc == LocHeader && ambient {
			credential = c.lex.IsAuthField(name) || svecLowerStringEqual(name, "cookie")
		}
		primaryPrio = c.lex.ClassifyPrimaryIDKey(name)
		fieldID = svecPublicFieldID(loc, name)
		authField = c.lex.IsAuthField(name)
		contentField = c.lex.IsContentField(name)
	}
	const (
		svecDigitMask0      = uint64(0x3ff) << '0'
		svecHexMask0        = svecDigitMask0
		svecHexMask1        = (uint64(0x3f) << ('A' - 64)) | (uint64(0x3f) << ('a' - 64))
		svecUUIDMask0       = svecHexMask0 | (uint64(1) << '-')
		svecAlphaIdentMask0 = svecDigitMask0 | (uint64(1) << '-') | (uint64(1) << '.')
		svecAlphaIdentMask1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (uint64(1) << ('_' - 64))
	)
	var purity, vecPurity float32
	if vec != nil {
		vecPurity = svecClamp01f(max(vec[DimNumericPurity], max(vec[DimAlphaIdentPurity], vec[DimHashLike])))
	}
	if rawMask != nil && len(raw) > 0 && (rawMask[2]|rawMask[3]) == 0 {
		c0 := raw[0]
		switch {
		case rawMask[0]&^svecDigitMask0 == 0 && rawMask[1] == 0:
			if len(raw) <= 32 {
				purity = 1
			} else {
				purity = .90
			}
		case ((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || c0 == '_') &&
			rawMask[0]&^svecAlphaIdentMask0 == 0 && rawMask[1]&^svecAlphaIdentMask1 == 0:
			if len(raw) <= 32 {
				purity = 1
			} else {
				purity = .78
			}
		case len(raw) >= 16 && len(raw) <= 128 &&
			rawMask[0]&^svecHexMask0 == 0 && rawMask[1]&^svecHexMask1 == 0:
			if len(raw) <= 32 {
				purity = 1
			} else {
				purity = .85
			}
		default:
			purity = svecFastPurityHint(raw)
		}
	} else {
		purity = svecFastPurityHint(raw)
	}
	f := svecFieldSummary{
		index:      index,
		slotIdx:    index,
		locIndex:   locIdx,
		container:  container,
		depth:      depth,
		eligible:   true,
		ambient:    ambient,
		credential: credential,
		purityHint: purity,
		vecPurity:  vecPurity,
		fieldID:    fieldID,
		raw:        raw,
	}
	if vec != nil {
		f.hasVec = true
		f.vecProse = svecClamp01f(vec[DimNaturalTextLike])
		f.vecLenLog = svecClamp01f(vec[DimPayloadLenLog])
		f.vecEnt = svecClamp01f(vec[DimShannonEntropy])
		f.vecEntJump = svecClamp01f(vec[DimEntropyJump])
		f.vecSym = svecClamp01f(vec[DimSymbolDensity])
		f.vecQuote = svecClamp01f(vec[DimQuoteImbalance])
		f.vecBracket = svecClamp01f(vec[DimBracketNesting])
		f.vecNestEnc = svecClamp01f(vec[DimNestedEncodeDepth])
		f.vecURLEnc = svecClamp01f(vec[DimURLEncodeDensity])
		f.vecUniEsc = svecClamp01f(vec[DimEvasionUnicodeSplit])
		f.vecPacker = svecClamp01f(vec[Dim2xEvasionPackerObfusc])
		f.vecMaxAtk = svecClamp01f(maxParamSlotAttack(vec))
		f.vecGenre[0] = svecClamp01f(vec[Dim2xSuppressProse])
		f.vecGenre[1] = svecClamp01f(max(vec[Dim2xSuppressSourceCode], vec[Dim2xSuppressMinifiedJS]))
		f.vecGenre[2] = svecClamp01f(vec[Dim2xSuppressArticleHTML])
		f.vecGenre[3] = svecClamp01f(max(vec[Dim2xSuppressCleanStruct], max(vec[Dim2xSuppressSafeURI], vec[DimBenignConfigSysSignal])))
		if loc != LocPath {
			for gi := 0; gi < 3; gi++ {
				if f.vecGenre[gi] > c.s4GenreMax[gi] {
					c.s4GenreMax[gi] = f.vecGenre[gi]
				}
			}
		}
		copy(f.vecTrans[:], vec[TransitionDimStart:TransitionDimStart+8])
		copy(f.vecSketch[:], vec[SketchDimStart:SketchDimStart+12])
		f.rankHint = httpRegionScore(vec, f.vecMaxAtk)
	}
	if rawMask != nil {
		f.hasRawMask = true
		f.rawMask = *rawMask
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
		if primaryPrio != 0 {
			digitsPossible := rawMask == nil || (rawMask[0]&^svecDigitMask0 == 0 && (rawMask[1]|rawMask[2]|rawMask[3]) == 0)
			if digitsPossible {
				if v, ok := svecParseInt64Digits(raw); ok {
					c.capturePrimaryIntID(v, primaryPrio, false, true, false)
				}
			}
		}
	}
	if dataPlane {
		if !hppJoined && !c.paramOpaque {
			if len(raw) == 36 {
				if rawMask == nil || (rawMask[0]&^svecUUIDMask0 == 0 && rawMask[1]&^svecHexMask1 == 0 && (rawMask[2]|rawMask[3]) == 0) {
					if svecUUIDLike(raw) {
						c.paramOpaque = true
					}
				}
			} else if len(raw) >= 16 && len(raw) <= 64 {
				if rawMask == nil || (rawMask[0]&^svecHexMask0 == 0 && rawMask[1]&^svecHexMask1 == 0 && (rawMask[2]|rawMask[3]) == 0) {
					if svecIsHexBytes(raw) {
						c.paramOpaque = true
					}
				}
			}
		}
		if !c.bizAuthField && authField {
			c.bizAuthField = true
		}
		if !c.bizContentField && contentField {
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
	return svecBizAuthSensitiveEntry(lex, ep, nil, fieldFlag, authPresence)
}

func svecBizAuthSensitiveEntry(lex *StateExtractLexicon, ep []byte, entry *svecRouteCacheEntry, fieldFlag bool, authPresence float32) float32 {
	if lex == nil {
		lex = DefaultStateExtractLexicon()
	}
	score := authPresence * .45
	if fieldFlag {
		score = max(score, float32(.82))
	}
	peak := float32(0)
	if entry != nil {
		peak = entry.authPathPeak
	} else {
		peak = svecAuthPathPeak(lex, ep)
	}
	if peak > score {
		score = peak
	}
	return svecClamp01f(score)
}

func svecBizContentIO(lex *StateExtractLexicon, ep []byte, containerMax float32, fieldFlag bool, stats *HTTPScanStats) float32 {
	return svecBizContentIOEntry(lex, ep, nil, containerMax, fieldFlag, stats, 0)
}

func svecBizContentIOEntry(lex *StateExtractLexicon, ep []byte, entry *svecRouteCacheEntry, containerMax float32, fieldFlag bool, stats *HTTPScanStats, collectorPayloadBytes int) float32 {
	if lex == nil {
		lex = DefaultStateExtractLexicon()
	}
	score := containerMax * .55
	if fieldFlag {
		score = max(score, float32(.68))
	}
	peak := float32(0)
	if entry != nil {
		peak = entry.contentPathPeak
	} else {
		peak = svecContentPathPeak(lex, ep)
	}
	if peak > score {
		score = peak
	}
	if stats != nil {
		payloadBytes := collectorPayloadBytes
		if stats.ProtocolBytes > 0 {
			payloadBytes = stats.PayloadBytes
		}
		if payloadBytes > 0 {
			score = max(score, svecClamp01(math.Log1p(float64(payloadBytes))/math.Log1p(65536))*.45)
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
