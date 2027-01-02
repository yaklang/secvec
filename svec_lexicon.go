// Copyright (c) 2026 yaklang.io
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Yaklang-Commercial

package secvec

import (
	"sync/atomic"
	"unsafe"

	"github.com/yaklang/secvec/plans"
)

func lexFoldByte(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

// ==================== Precompiled ASCII case-folding token sets ====================

// asciiTokenSet is an immutable, zero-allocation open-addressing hash table of
// lowercase ASCII tokens. Its length mask is a power of two minus one, so
// ContainsFold/ContainsFoldString perform O(1) probes with zero allocations.
type asciiTokenSet struct {
	slots          []string
	mask           uint64
	minLen, maxLen int
}

func asciiLowerString(s string) string {
	needs := false
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			needs = true
			break
		}
	}
	if !needs {
		return s
	}
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		b[i] = lexFoldByte(s[i])
	}
	return string(b)
}

func asciiHashFoldBytes(b []byte) uint64 {
	h := uint64(14695981039346656037)
	for i := 0; i < len(b); i++ {
		h = (h ^ uint64(lexFoldByte(b[i]))) * 1099511628211
	}
	h ^= h >> 33
	h *= 0xff51afd7ed558ccd
	h ^= h >> 33
	return h
}

func asciiHashLowerString(s string) uint64 {
	h := uint64(14695981039346656037)
	for i := 0; i < len(s); i++ {
		h = (h ^ uint64(lexFoldByte(s[i]))) * 1099511628211
	}
	h ^= h >> 33
	h *= 0xff51afd7ed558ccd
	h ^= h >> 33
	return h
}

func asciiEqualFoldLowerBytes(b []byte, lower string) bool {
	if len(b) != len(lower) {
		return false
	}
	for i := 0; i < len(b); i++ {
		if lexFoldByte(b[i]) != lower[i] {
			return false
		}
	}
	return true
}

func asciiEqualFoldLowerString(s, lower string) bool {
	if len(s) != len(lower) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if lexFoldByte(s[i]) != lower[i] {
			return false
		}
	}
	return true
}

func buildASCIITokenSet(tokens []string) asciiTokenSet {
	if len(tokens) == 0 {
		return asciiTokenSet{}
	}
	size := 2
	need := len(tokens) * 2
	for size < need {
		size <<= 1
	}
	slots := make([]string, size)
	mask := uint64(size - 1)
	minLen := int(^uint(0) >> 1)
	maxLen := 0
	count := 0
	for _, raw := range tokens {
		if len(raw) == 0 {
			continue
		}
		tok := asciiLowerString(raw)
		idx := asciiHashLowerString(tok) & mask
		exists := false
		for slots[idx] != "" {
			if slots[idx] == tok {
				exists = true
				break
			}
			idx = (idx + 1) & mask
		}
		if exists {
			continue
		}
		slots[idx] = tok
		count++
		if len(tok) < minLen {
			minLen = len(tok)
		}
		if len(tok) > maxLen {
			maxLen = len(tok)
		}
	}
	if count == 0 {
		return asciiTokenSet{}
	}
	return asciiTokenSet{slots: slots, mask: mask, minLen: minLen, maxLen: maxLen}
}

func (s *asciiTokenSet) ContainsFold(b []byte) bool {
	if s == nil || len(s.slots) == 0 || len(b) < s.minLen || len(b) > s.maxLen {
		return false
	}
	idx := asciiHashFoldBytes(b) & s.mask
	for probes := 0; probes < len(s.slots); probes++ {
		tok := s.slots[idx]
		if tok == "" {
			return false
		}
		if len(tok) == len(b) && asciiEqualFoldLowerBytes(b, tok) {
			return true
		}
		idx = (idx + 1) & s.mask
	}
	return false
}

func (s *asciiTokenSet) ContainsFoldString(str string) bool {
	if s == nil || len(s.slots) == 0 || len(str) < s.minLen || len(str) > s.maxLen {
		return false
	}
	idx := asciiHashLowerString(str) & s.mask
	for probes := 0; probes < len(s.slots); probes++ {
		tok := s.slots[idx]
		if tok == "" {
			return false
		}
		if len(tok) == len(str) && asciiEqualFoldLowerString(str, tok) {
			return true
		}
		idx = (idx + 1) & s.mask
	}
	return false
}

func stringBytesView(s string) []byte {
	if len(s) == 0 {
		return nil
	}
	return unsafe.Slice(unsafe.StringData(s), len(s))
}

// svecProjSlot compresses an 8-bucket signed projection target into one byte:
// bits 0..2 hold the bucket and bit 7 selects subtraction.
type svecProjSlot uint8

func svecProjSlotFromHash(h uint64) svecProjSlot {
	h = svecMix64(h)
	p := svecProjSlot(h & 7)
	if h>>63 != 0 {
		p |= 0x80
	}
	return p
}

func makeSVecProjSlot(domain uint64, lowerToken []byte) svecProjSlot {
	h := svecSketchSeed ^ domain ^ uint64(len(lowerToken))*0x9e3779b97f4a7c15
	h = svecHashLowerUpdate(h, lowerToken)
	return svecProjSlotFromHash(h)
}

func makeSVecProjSlotString(domain uint64, token string) svecProjSlot {
	h := svecSketchSeed ^ domain ^ uint64(len(token))*0x9e3779b97f4a7c15
	h = svecHashLowerStringUpdate(h, token)
	return svecProjSlotFromHash(h)
}

func applySVecProjSlot(block *[8]float32, p svecProjSlot, weight float32) {
	if block == nil || weight == 0 {
		return
	}
	if p&0x80 != 0 {
		block[p&7] -= weight
	} else {
		block[p&7] += weight
	}
}

func asciiBytesHasPrefixFold(b []byte, lowerPrefix string) bool {
	if len(b) < len(lowerPrefix) {
		return false
	}
	for i := 0; i < len(lowerPrefix); i++ {
		if lexFoldByte(b[i]) != lowerPrefix[i] {
			return false
		}
	}
	return true
}

func asciiBytesHasSuffixFold(b []byte, lowerSuffix string) bool {
	if len(b) < len(lowerSuffix) {
		return false
	}
	off := len(b) - len(lowerSuffix)
	for i := 0; i < len(lowerSuffix); i++ {
		if lexFoldByte(b[off+i]) != lowerSuffix[i] {
			return false
		}
	}
	return true
}

// asciiContainsFold searches haystack for needle using ASCII case-folding with
// no allocation. needle may be mixed case; both sides fold through asciiLowerLUT.
func asciiContainsFold(haystack []byte, needle string) bool {
	if len(needle) == 0 {
		return true
	}
	if len(needle) > len(haystack) {
		return false
	}
	first := lexFoldByte(needle[0])
	limit := len(haystack) - len(needle)
	for i := 0; i <= limit; i++ {
		if lexFoldByte(haystack[i]) != first {
			continue
		}
		j := 1
		for ; j < len(needle); j++ {
			if lexFoldByte(haystack[i+j]) != lexFoldByte(needle[j]) {
				break
			}
		}
		if j == len(needle) {
			return true
		}
	}
	return false
}

type asciiAffixSet struct {
	exact      asciiTokenSet
	prefixes   []string
	suffixes   []string
	substrings []string
}

func buildASCIIAffixSet(exact, prefixes, suffixes, substrings []string) asciiAffixSet {
	lower := func(in []string) []string {
		if len(in) == 0 {
			return nil
		}
		out := make([]string, len(in))
		for i, s := range in {
			out[i] = asciiLowerString(s)
		}
		return out
	}
	return asciiAffixSet{
		exact:      buildASCIITokenSet(exact),
		prefixes:   lower(prefixes),
		suffixes:   lower(suffixes),
		substrings: lower(substrings),
	}
}

func (a *asciiAffixSet) ContainsFold(b []byte) bool {
	if a == nil {
		return false
	}
	if a.exact.ContainsFold(b) {
		return true
	}
	for _, p := range a.prefixes {
		if asciiBytesHasPrefixFold(b, p) {
			return true
		}
	}
	for _, s := range a.suffixes {
		if asciiBytesHasSuffixFold(b, s) {
			return true
		}
	}
	for _, sub := range a.substrings {
		if asciiContainsFold(b, sub) {
			return true
		}
	}
	return false
}

func (a *asciiAffixSet) ContainsFoldString(s string) bool {
	if a == nil {
		return false
	}
	if a.exact.ContainsFoldString(s) {
		return true
	}
	if len(s) == 0 {
		return false
	}
	b := stringBytesView(s)
	for _, p := range a.prefixes {
		if asciiBytesHasPrefixFold(b, p) {
			return true
		}
	}
	for _, suf := range a.suffixes {
		if asciiBytesHasSuffixFold(b, suf) {
			return true
		}
	}
	for _, sub := range a.substrings {
		if asciiContainsFold(b, sub) {
			return true
		}
	}
	return false
}

// ==================== Named default vocabulary ====================

var (
	authHeaderNames = []string{
		"x-api-key", "x-auth-token", "x-access-token", "api-key", "apikey",
		"x-token", "token", "access-token", "auth-token", "x-jwt-token", "x-session-token",
	}
	methodOverrideHeaderNames = []string{
		"x-http-method-override", "x-method-override", "x-original-method",
	}
	proxyIPHeaderNames = []string{
		"cf-connecting-ip", "true-client-ip", "x-real-ip", "x-client-ip", "x-forwarded-for", "forwarded",
	}
	infraTraceHeaderNames = []string{
		"cf-ray", "cf-connecting-ip", "cf-ipcountry", "cf-visitor", "cdn-loop", "true-client-ip",
		"x-amzn-trace-id", "x-amz-cf-id", "x-request-id", "x-correlation-id", "x-trace-id",
		"traceparent", "tracestate", "baggage", "via", "x-forwarded-for", "x-forwarded-proto",
		"x-forwarded-port", "x-forwarded-host", "x-real-ip",
	}
	infraTracePrefixes = []string{
		"x-b3-", "x-envoy-", "x-datadog-", "x-cloud-trace-", "x-akamai-", "x-fastly-",
	}
	boilerplateHeaderNames = []string{
		"host", "te", "via", "dnt", "accept", "origin", "cookie", "pragma", "expect",
		"referer", "upgrade", "priority", "if-match", "if-none-match", "if-modified-since",
		"if-unmodified-since", "if-range", "range", "user-agent", "connection", "keep-alive",
		"content-type", "content-length", "content-encoding", "content-language", "content-location",
		"content-md5", "content-range", "content-disposition", "cache-control", "accept-charset",
		"accept-language", "accept-encoding", "accept-ranges", "authorization", "proxy-authorization",
		"transfer-encoding", "expect-ct", "forwarded", "x-forwarded-for", "x-forwarded-host",
		"x-forwarded-proto", "x-forwarded-port", "x-real-ip", "true-client-ip", "cf-connecting-ip",
		"x-client-ip", "x-requested-with", "upgrade-insecure-requests", "sec-fetch-mode",
		"sec-fetch-site", "sec-fetch-dest", "sec-fetch-user", "sec-fetch-storage",
		"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "sec-ch-ua-full-version",
		"sec-ch-ua-platform-version", "sec-ch-ua-model", "sec-ch-ua-arch", "sec-ch-ua-bitness",
	}
	sessionCookieExactNames = []string{
		"sid", "ssid", "jwt", "auth", "token", "sess", "session", "sessionid", "session_id",
		"jsessionid", "phpsessid", "asp.netsessionid", "asp.net_sessionid", "aspsessionid",
		"connect.sid", "access_token", "id_token", "auth_token", "laravel_session",
		"rack.session", "_session_id", "ci_session",
	}
	sessionCookieStems = []string{
		"session", "sess", "sid", "token", "jwt", "auth", "sso", "ticket",
	}
	nonSessionCookieExactNames = []string{
		"_gid", "_fbp", "_fbc", "_uetsid", "_uetvid", "_clck", "_clsk", "theme", "skin",
		"dark_mode", "mode", "lang", "language", "locale", "tz", "timezone", "currency",
		"region", "country", "consent", "cookie_consent", "gdpr", "csrftoken", "csrf_token",
		"_csrf", "csrfid", "xsrf-token", "x-csrf-token", "tab", "sidebar", "layout",
	}
	nonSessionCookiePrefixes = []string{
		"_ga", "_gat", "_gcl_", "_pk_", "hm_lvt_", "hm_lpvt_", "utm_", "mp_", "amplitude_",
		"intercom-", "ajs_", "optimizely", "csrf", "xsrf",
	}
	garbageCredentialNames = []string{
		"null", "undefined", "none", "nil", "nan", "false", "true", "deleted", "empty",
		"anonymous", "guest", "bearer", "basic", "[object object]", "\"\"", "''",
	}
	entityIDSuffixNames        = []string{"id", "uid", "uuid", "no", "num", "seq"}
	nonEntityScalarPrefixNames = []string{"page", "time", "timestamp", "duration", "elapsed", "latency"}
	nonEntityScalarSuffixNames = []string{"size", "limit", "offset", "count", "type", "status", "sort", "time", "date", "nano", "nanos", "micro", "micros", "milli", "millis", "unix", "epoch", "errno", "yesno"}
	containerScopeIDKeyNames   = []string{
		"tenantid", "orgid", "organizationid", "appid", "applicationid", "projectid",
		"workspaceid", "siteid", "channelid", "clientid",
	}
	nonEntityScalarKeyNames = []string{
		"page", "pageno", "pagenum", "pageindex", "pagesize", "perpage", "limit", "offset",
		"cursor", "sort", "sortby", "order", "orderby", "dir", "direction", "status", "state",
		"type", "kind", "category", "mode", "format", "lang", "locale", "version", "ver", "v",
		"code", "errno", "timestamp", "ts", "t", "nonce", "sign", "signature", "callback",
		"jsonp", "csrfid", "requestid", "traceid",
	}
	authFieldNameList = []string{
		"pw", "pwd", "otp", "pin", "pass", "user", "totp", "token", "email", "login",
		"passwd", "secret", "apikey", "account", "session", "api_key", "password",
		"username", "passcode", "credential", "id_token", "refresh_token", "access_token",
		"client_secret", "authorization", "auth_token", "sessionid", "session_id",
	}
	contentFieldNameList = []string{
		"body", "text", "file", "query", "title", "upload", "prompt", "message",
		"content", "comment", "webhook", "article", "payload", "document", "filename",
		"operationname", "description", "html", "markdown", "data", "blob", "attachment",
	}
	authPathTokenList = []string{
		"login", "signin", "sign-in", "auth", "oauth", "sso", "token", "session",
		"password", "passwd", "credential", "register", "admin", "manage", "account",
	}
	authPathStrongList   = []string{"login", "signin", "auth", "oauth", "sso", "password", "passwd", "credential"}
	authPathAdminList    = []string{"admin", "manage"}
	authPathMediumList   = []string{"token", "session", "register"}
	contentPathTokenList = []string{
		"message", "content", "comment", "article", "post", "upload", "file", "webhook",
		"callback", "hook", "rpc", "graphql", "mcp", "event", "notify", "notification",
		"document", "chat", "export", "batch",
	}
	contentPathStrongList       = []string{"upload", "file", "webhook", "rpc", "graphql", "mcp", "chat"}
	contentPathMediumList       = []string{"export", "batch"}
	postReadPathTokenList       = []string{"graphql", "/rpc", "query", "search", "read"}
	bulkExportPathTokenList     = []string{"export", "batch", "bulk", "download", "backup", "dump", "archive"}
	collectionListPathTokenList = []string{"search", "list", "query", "browse", "index"}
	staticAssetExtList          = []string{
		".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff",
		".woff2", ".ttf", ".map", ".webp", ".mp4", ".pdf",
	}
	scannerUATokens = []string{
		"sqlmap", "nikto", "nmap", "masscan", "zgrab", "nuclei", "acunetix", "nessus",
		"dirbuster", "gobuster", "ffuf", "wfuzz", "whatweb", "wpscan", "openvas", "burpsuite",
	}
	aiAgentUATokens = []string{
		"openai", "chatgpt", "claude", "anthropic", "gemini", "llm", "autogpt", "langchain",
		"mcp-client", "ai-agent",
	}
	cliSDKSigTokens = []string{
		"curl/", "wget/", "python-requests", "python-urllib", "aiohttp", "go-http-client",
		"okhttp", "apache-httpclient", "axios/", "node-fetch", "undici", "libwww", "httpie",
		"powershell", "winhttp", "postmanruntime", "insomnia", "scrapy",
	}
	headlessUATokens = []string{"headlesschrome", "phantomjs", "selenium"}
	crawlerUATokens  = []string{"bot", "spider", "crawl", "slurp"}
)

const (
	containerContentTypeMultipart = "multipart/"
	containerContentTypeProtobuf  = "protobuf"
	containerContentTypeGRPC      = "grpc"
	containerContentTypeGraphQL   = "graphql"
	containerContentTypeXML       = "xml"
	containerContentTypeJSON      = "json"
	containerContentTypeForm      = "x-www-form-urlencoded"
)

// ==================== Compiled lexicon ====================

const (
	svecHeaderRoleOrdinary uint8 = iota
	svecHeaderRoleUA
	svecHeaderRoleAccept
	svecHeaderRoleAcceptLang
	svecHeaderRoleSecFetch
	svecHeaderRoleSecCH
	svecHeaderRoleHost
	svecHeaderRoleAuth
	svecHeaderRoleCookie
)

type svecCompiledHeaderKey struct {
	isProxy          bool
	isInfraTrace     bool
	isMethodOverride bool
	isAuthHeader     bool
	role             uint8
	proxyPrio        uint8
	hdrProj          svecProjSlot
	biPrevProj       svecProjSlot
	biCurProj        svecProjSlot
}

func svecProxyAddrPrioOf(kLow []byte) uint8 {
	switch {
	case asciiEqualFoldLowerBytes(kLow, "cf-connecting-ip"):
		return 5
	case asciiEqualFoldLowerBytes(kLow, "true-client-ip"):
		return 4
	case asciiEqualFoldLowerBytes(kLow, "x-real-ip"):
		return 3
	case asciiEqualFoldLowerBytes(kLow, "x-client-ip"):
		return 2
	case asciiEqualFoldLowerBytes(kLow, "x-forwarded-for"):
		return 1
	case asciiEqualFoldLowerBytes(kLow, "forwarded"):
		return 6
	default:
		return 0
	}
}

func svecHeaderRoleOf(kLow []byte) uint8 {
	switch {
	case asciiEqualFoldLowerBytes(kLow, "user-agent"):
		return svecHeaderRoleUA
	case asciiEqualFoldLowerBytes(kLow, "accept"):
		return svecHeaderRoleAccept
	case asciiEqualFoldLowerBytes(kLow, "accept-language"):
		return svecHeaderRoleAcceptLang
	case asciiBytesHasPrefixFold(kLow, "sec-fetch-"):
		return svecHeaderRoleSecFetch
	case asciiEqualFoldLowerBytes(kLow, "sec-ch-ua") || asciiBytesHasPrefixFold(kLow, "sec-ch-ua-"):
		return svecHeaderRoleSecCH
	case asciiEqualFoldLowerBytes(kLow, "host") || asciiEqualFoldLowerBytes(kLow, ":authority"):
		return svecHeaderRoleHost
	case asciiEqualFoldLowerBytes(kLow, "authorization"):
		return svecHeaderRoleAuth
	case asciiEqualFoldLowerBytes(kLow, "cookie"):
		return svecHeaderRoleCookie
	default:
		return svecHeaderRoleOrdinary
	}
}

var svecLexiconIDSeq atomic.Uint64

// StateLexiconOptions extends the immutable default extraction lexicon.
type StateLexiconOptions struct {
	ExtraAuthHeaders        []string
	ExtraSessionCookies     []string
	ExtraNonSessionCookies  []string
	ExtraInfraTraceHeaders  []string
	ExtraInfraTracePrefixes []string
	ExtraEntityIDKeys       []string
	ExtraContainerIDKeys    []string
	MinCredentialBytes      int
}

// StateExtractLexicon owns all precompiled ASCII-case-folding vocabularies used
// by first-pass extraction. It is immutable after construction and safe for
// concurrent readers.
type StateExtractLexicon struct {
	AuthHeaders              asciiTokenSet
	MethodOverrideHeaders    asciiTokenSet
	ProxyIPHeaders           []string
	proxyIPSet               asciiTokenSet
	InfraTraceHeaders        asciiAffixSet
	BoilerplateHeaders       asciiTokenSet
	SessionCookieExact       asciiTokenSet
	SessionCookieStems       []string
	NonSessionCookies        asciiAffixSet
	GarbageCredentials       asciiTokenSet
	EntityIDSuffixes         []string
	ContainerScopeIDKeys     asciiTokenSet
	NonEntityScalarKeys      asciiTokenSet
	AuthFieldNames           asciiTokenSet
	ContentFieldNames        asciiTokenSet
	AuthPathTokens           []string
	ContentPathTokens        []string
	PostReadPathTokens       []string
	BulkExportPathTokens     []string
	CollectionListPathTokens []string
	StaticAssetExts          []string
	ScannerUATokens          []string
	CLISDKSigTokens          []string
	AIAgentUATokens          []string
	MinCredentialBytes       int

	id              uint64
	compiledHeaders []svecCompiledHeaderKey

	authPathStrong    asciiTokenSet
	authPathAdmin     asciiTokenSet
	authPathMedium    asciiTokenSet
	contentPathStrong asciiTokenSet
	contentPathMedium asciiTokenSet
	headlessUA        asciiTokenSet
	crawlerUA         asciiTokenSet
	entityIDExtras    []string
}

func normalizeLexiconKey(s string) string {
	var buf [64]byte
	n := 0
	for i := 0; i < len(s) && n < len(buf); i++ {
		c := lexFoldByte(s[i])
		if c == '_' || c == '-' {
			continue
		}
		buf[n] = c
		n++
	}
	return string(buf[:n])
}

// NewStateExtractLexicon compiles a lexicon from the default vocabulary plus
// the requested extensions.
func NewStateExtractLexicon(opts StateLexiconOptions) *StateExtractLexicon {
	appendStrings := func(base []string, extra []string) []string {
		if len(extra) == 0 {
			return append([]string(nil), base...)
		}
		out := make([]string, 0, len(base)+len(extra))
		out = append(out, base...)
		out = append(out, extra...)
		return out
	}
	auth := appendStrings(authHeaderNames, opts.ExtraAuthHeaders)
	methodOverride := appendStrings(methodOverrideHeaderNames, nil)
	proxyIP := appendStrings(proxyIPHeaderNames, nil)
	infraExact := appendStrings(infraTraceHeaderNames, opts.ExtraInfraTraceHeaders)
	infraPrefix := appendStrings(infraTracePrefixes, opts.ExtraInfraTracePrefixes)
	sessionExact := appendStrings(sessionCookieExactNames, opts.ExtraSessionCookies)
	nonSessionExact := appendStrings(nonSessionCookieExactNames, opts.ExtraNonSessionCookies)
	entitySuffixes := appendStrings(entityIDSuffixNames, nil)
	var extraEntity []string
	for _, k := range opts.ExtraEntityIDKeys {
		nk := normalizeLexiconKey(k)
		if nk != "" {
			extraEntity = append(extraEntity, nk)
		}
	}
	containerKeys := appendStrings(containerScopeIDKeyNames, nil)
	for _, k := range opts.ExtraContainerIDKeys {
		if nk := normalizeLexiconKey(k); nk != "" {
			containerKeys = append(containerKeys, nk)
		}
	}
	nonEntity := appendStrings(nonEntityScalarKeyNames, nil)
	entitySuffixes = append(entitySuffixes, extraEntity...)
	minCred := opts.MinCredentialBytes
	if minCred <= 0 {
		minCred = 8
	}
	lex := &StateExtractLexicon{
		AuthHeaders:              buildASCIITokenSet(auth),
		MethodOverrideHeaders:    buildASCIITokenSet(methodOverride),
		ProxyIPHeaders:           proxyIP,
		proxyIPSet:               buildASCIITokenSet(proxyIP),
		InfraTraceHeaders:        buildASCIIAffixSet(infraExact, infraPrefix, nil, nil),
		BoilerplateHeaders:       buildASCIITokenSet(boilerplateHeaderNames),
		SessionCookieExact:       buildASCIITokenSet(sessionExact),
		SessionCookieStems:       append([]string(nil), sessionCookieStems...),
		NonSessionCookies:        buildASCIIAffixSet(nonSessionExact, nonSessionCookiePrefixes, nil, nil),
		GarbageCredentials:       buildASCIITokenSet(garbageCredentialNames),
		EntityIDSuffixes:         entitySuffixes,
		ContainerScopeIDKeys:     buildASCIITokenSet(containerKeys),
		NonEntityScalarKeys:      buildASCIITokenSet(nonEntity),
		AuthFieldNames:           buildASCIITokenSet(authFieldNameList),
		ContentFieldNames:        buildASCIITokenSet(contentFieldNameList),
		AuthPathTokens:           append([]string(nil), authPathTokenList...),
		ContentPathTokens:        append([]string(nil), contentPathTokenList...),
		PostReadPathTokens:       append([]string(nil), postReadPathTokenList...),
		BulkExportPathTokens:     append([]string(nil), bulkExportPathTokenList...),
		CollectionListPathTokens: append([]string(nil), collectionListPathTokenList...),
		StaticAssetExts:          append([]string(nil), staticAssetExtList...),
		ScannerUATokens:          append([]string(nil), scannerUATokens...),
		CLISDKSigTokens:          append([]string(nil), cliSDKSigTokens...),
		AIAgentUATokens:          append([]string(nil), aiAgentUATokens...),
		MinCredentialBytes:       minCred,
		authPathStrong:           buildASCIITokenSet(authPathStrongList),
		authPathAdmin:            buildASCIITokenSet(authPathAdminList),
		authPathMedium:           buildASCIITokenSet(authPathMediumList),
		contentPathStrong:        buildASCIITokenSet(contentPathStrongList),
		contentPathMedium:        buildASCIITokenSet(contentPathMediumList),
		headlessUA:               buildASCIITokenSet(headlessUATokens),
		crawlerUA:                buildASCIITokenSet(crawlerUATokens),
		entityIDExtras:           extraEntity,
	}
	lex.id = svecLexiconIDSeq.Add(1)
	hp := plans.RequestHeaderPlan()
	nHdr := 1
	for hp != nil && hp.Name(uint16(nHdr)) != "" {
		nHdr++
	}
	lex.compiledHeaders = make([]svecCompiledHeaderKey, nHdr)
	for id := 1; id < nHdr; id++ {
		k := []byte(hp.Name(uint16(id)))
		var meta svecCompiledHeaderKey
		meta.isProxy = lex.IsProxyHeader(k)
		meta.isInfraTrace = lex.IsInfraTraceHeader(k)
		meta.isMethodOverride = lex.IsMethodOverrideHeader(k)
		meta.isAuthHeader = lex.IsAuthHeader(k)
		meta.role = svecHeaderRoleOf(k)
		meta.proxyPrio = svecProxyAddrPrioOf(k)
		meta.hdrProj = makeSVecProjSlot(svecDomainClientHeader, k)
		meta.biPrevProj = makeSVecProjSlot(svecDomainClientBigram, k[:min(len(k), 48)])
		meta.biCurProj = makeSVecProjSlot(svecDomainClientBigram^0x94d049bb133111eb, k)
		lex.compiledHeaders[id] = meta
	}
	return lex
}

var defaultStateExtractLexicon = NewStateExtractLexicon(StateLexiconOptions{})

// DefaultStateExtractLexicon returns the process-wide precompiled lexicon.
func DefaultStateExtractLexicon() *StateExtractLexicon {
	return defaultStateExtractLexicon
}

func (lex *StateExtractLexicon) IsAuthHeader(kLow []byte) bool {
	return lex != nil && lex.AuthHeaders.ContainsFold(kLow)
}

func (lex *StateExtractLexicon) IsMethodOverrideHeader(kLow []byte) bool {
	return lex != nil && lex.MethodOverrideHeaders.ContainsFold(kLow)
}

func (lex *StateExtractLexicon) IsProxyHeader(kLow []byte) bool {
	return lex != nil && lex.proxyIPSet.ContainsFold(kLow)
}

func (lex *StateExtractLexicon) IsInfraTraceHeader(kLow []byte) bool {
	return lex != nil && lex.InfraTraceHeaders.ContainsFold(kLow)
}

func (lex *StateExtractLexicon) IsBoilerplateHeader(name string) bool {
	if lex == nil {
		lex = DefaultStateExtractLexicon()
	}
	if lex.BoilerplateHeaders.ContainsFoldString(name) {
		return true
	}
	b := stringBytesView(name)
	return httpHasPrefixFold(b, "sec-fetch-") || httpHasPrefixFold(b, "sec-ch-ua")
}

func (lex *StateExtractLexicon) IsNonSessionCookie(name []byte) bool {
	return lex != nil && lex.NonSessionCookies.ContainsFold(name)
}

func (lex *StateExtractLexicon) IsSessionCookie(name []byte) bool {
	if lex == nil || len(name) == 0 {
		return false
	}
	if lex.IsNonSessionCookie(name) {
		return false
	}
	if lex.SessionCookieExact.ContainsFold(name) {
		return true
	}
	for _, stem := range lex.SessionCookieStems {
		if asciiContainsFold(name, stem) {
			return true
		}
	}
	return false
}

func (lex *StateExtractLexicon) IsGarbageCredential(val []byte) bool {
	if lex == nil {
		lex = DefaultStateExtractLexicon()
	}
	if len(val) < lex.MinCredentialBytes {
		return true
	}
	if lex.GarbageCredentials.ContainsFold(val) {
		return true
	}
	limit := len(val)
	if limit > 16 {
		limit = 16
	}
	if limit > 1 {
		first := val[0]
		allSame := true
		for i := 1; i < limit; i++ {
			if val[i] != first {
				allSame = false
				break
			}
		}
		if allSame {
			return true
		}
	}
	return false
}

func (lex *StateExtractLexicon) IsAuthField(name string) bool {
	if lex == nil {
		lex = DefaultStateExtractLexicon()
	}
	return lex.AuthFieldNames.ContainsFoldString(name)
}

func (lex *StateExtractLexicon) IsContentField(name string) bool {
	if lex == nil {
		lex = DefaultStateExtractLexicon()
	}
	return lex.ContentFieldNames.ContainsFoldString(name)
}

func normalizedKeyEndsWith(norm []byte, suffix string) bool {
	if len(suffix) == 0 || len(norm) < len(suffix) {
		return false
	}
	off := len(norm) - len(suffix)
	for i := 0; i < len(suffix); i++ {
		if norm[off+i] != suffix[i] {
			return false
		}
	}
	return true
}

func bytesEqualLowerPrefix(b []byte, lowerPrefix string) bool {
	if len(b) < len(lowerPrefix) {
		return false
	}
	for i := 0; i < len(lowerPrefix); i++ {
		if b[i] != lowerPrefix[i] {
			return false
		}
	}
	return true
}

// ClassifyPrimaryIDKey returns 0 (not an entity ID), 1 (outer container scope
// ID), or 2 (specific business entity ID).
func (lex *StateExtractLexicon) ClassifyPrimaryIDKey(name string) uint8 {
	if lex == nil {
		lex = DefaultStateExtractLexicon()
	}
	if len(name) == 0 {
		return 0
	}
	start := 0
	for i := len(name) - 1; i >= 0; i-- {
		if name[i] == '.' || name[i] == '[' {
			start = i + 1
			break
		}
	}
	end := len(name)
	if end > start && name[end-1] == ']' {
		end--
	}
	var buf [40]byte
	n := 0
	for i := start; i < end && n < len(buf); i++ {
		c := lexFoldByte(name[i])
		if c == '_' || c == '-' {
			continue
		}
		buf[n] = c
		n++
	}
	if n == 0 {
		return 0
	}
	norm := buf[:n]
	for _, pre := range nonEntityScalarPrefixNames {
		if n >= len(pre) && bytesEqualLowerPrefix(norm, pre) {
			return 0
		}
	}
	for _, suf := range nonEntityScalarSuffixNames {
		if normalizedKeyEndsWith(norm, suf) {
			return 0
		}
	}
	if lex.NonEntityScalarKeys.ContainsFold(norm) {
		return 0
	}
	if lex.ContainerScopeIDKeys.ContainsFold(norm) {
		return 1
	}
	for _, suf := range lex.EntityIDSuffixes {
		if bytesEqualLowerString(norm, suf) || normalizedKeyEndsWith(norm, suf) {
			return 2
		}
	}
	for _, suf := range lex.entityIDExtras {
		if bytesEqualLowerString(norm, suf) || normalizedKeyEndsWith(norm, suf) {
			return 2
		}
	}
	return 0
}

func bytesEqualLowerString(b []byte, lower string) bool {
	if len(b) != len(lower) {
		return false
	}
	for i := 0; i < len(b); i++ {
		if b[i] != lower[i] {
			return false
		}
	}
	return true
}

func (lex *StateExtractLexicon) IsPostReadEndpoint(ep []byte) bool {
	if lex == nil {
		lex = DefaultStateExtractLexicon()
	}
	for _, kw := range lex.PostReadPathTokens {
		if svecEndpointContains(ep, kw) {
			return true
		}
	}
	return false
}

func (lex *StateExtractLexicon) IsBulkExportEndpoint(ep []byte) bool {
	if lex == nil {
		lex = DefaultStateExtractLexicon()
	}
	for _, kw := range lex.BulkExportPathTokens {
		if svecEndpointContains(ep, kw) {
			return true
		}
	}
	return false
}

func (lex *StateExtractLexicon) IsCollectionListEndpoint(ep []byte) bool {
	if lex == nil {
		lex = DefaultStateExtractLexicon()
	}
	for _, kw := range lex.CollectionListPathTokens {
		if svecEndpointContains(ep, kw) {
			return true
		}
	}
	return false
}

func (lex *StateExtractLexicon) HasStaticAssetExt(seg []byte) bool {
	if lex == nil {
		lex = DefaultStateExtractLexicon()
	}
	for _, ext := range lex.StaticAssetExts {
		if len(seg) > len(ext) && httpHasSuffixFold(seg, ext) {
			return true
		}
	}
	return false
}

// UAScore classifies a User-Agent using the precompiled lexicon token lists.
func (lex *StateExtractLexicon) UAScore(ua []byte) (browser bool, automation float32, core string) {
	if lex == nil {
		lex = DefaultStateExtractLexicon()
	}
	if len(ua) == 0 {
		return false, .55, ""
	}
	for _, kw := range headlessUATokens {
		if asciiContainsFold(ua, kw) {
			return false, .85, "headless"
		}
	}
	switch {
	case asciiContainsFold(ua, "mozilla/5.0"):
		browser = true
		switch {
		case asciiContainsFold(ua, "edg/"):
			core = "edge"
		case asciiContainsFold(ua, "chrome/"):
			core = "chrome"
		case asciiContainsFold(ua, "firefox/"):
			core = "firefox"
		case asciiContainsFold(ua, "safari/"):
			core = "safari"
		default:
			core = "mozilla"
		}
	case asciiContainsFold(ua, "chrome/"):
		core = "chrome"
	case asciiContainsFold(ua, "firefox/"):
		core = "firefox"
	case asciiContainsFold(ua, "safari/"):
		core = "safari"
	}
	for _, kw := range lex.ScannerUATokens {
		if asciiContainsFold(ua, kw) {
			return false, .95, "scanner"
		}
	}
	for _, kw := range lex.AIAgentUATokens {
		if asciiContainsFold(ua, kw) {
			return false, .85, "aiagent"
		}
	}
	for _, kw := range lex.CLISDKSigTokens {
		if asciiContainsFold(ua, kw) {
			return false, .80, "sdk"
		}
	}
	for _, kw := range crawlerUATokens {
		if asciiContainsFold(ua, kw) {
			return false, .60, "bot"
		}
	}
	if asciiContainsFold(ua, "compatible;") {
		hasModernEngine := asciiContainsFold(ua, "chrome/") ||
			asciiContainsFold(ua, "firefox/") ||
			asciiContainsFold(ua, "safari/") ||
			asciiContainsFold(ua, "edg/") ||
			asciiContainsFold(ua, "opr/")
		if !hasModernEngine {
			return false, .50, "bot"
		}
	}
	if browser {
		return true, 0, core
	}
	if asciiContainsFold(ua, "java/") || asciiContainsFold(ua, "ruby") || asciiContainsFold(ua, "php/") {
		return false, .75, "sdk"
	}
	if core != "" {
		return false, .45, core
	}
	return false, .45, "other"
}
