package secvec

import "github.com/yaklang/minirehs/ragel"

// Protocol flags and the segmented cursor share these declarations.
// Only the path cursor sees the path in the production request pipeline.
var pathStaticWords = []string{".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map", ".webp"}
var pathAuthWords = []string{"/login", "/signin", "/sign-in", "/oauth", "/sso", "/auth/", "/authenticate", "/token", "/mfa", "/2fa", "/session"}
var pathBulkWords = []string{"/export", "/backup", "/dump", "/download/all", "/batch-download", ".sql", ".csv", ".tar.gz", ".bak"}
var pathUploadWords = []string{"/upload", "/avatar", "/import", "/attachment", "/media"}
var pathRPCWords = []string{"/webhook", "/callback", "/notify", "/rpc", "/jsonrpc", "/graphql", "/mcp", "/grpc"}
var pathAdminWords = []string{"/admin", "/manage", "/console", "/internal", "/system", "/settings", "/config",
	"/role", "/permission", ".php", ".jsp", ".asp", ".aspx", "/cgi-bin"}
var pathDebugWords = []string{"/.env", "/.git", "/actuator", "/swagger", "/openapi", "/api-docs",
	"/debug", "/phpinfo", "/server-status", "/pprof", "/heapdump", "/trace"}
var pathMetricsWords = []string{"/metrics", "/.well-known"}
var pathSensitiveSuffixWords = []string{".env", ".bak", ".swp", ".old", ".save", ".pem", ".key", ".tfvars", ".sql"}
var pathSensitiveCompositeWords = []string{".tfvars.json", ".sql.gz", ".sql.zip", ".sqlite"}
var pathSensitiveContainsWords = []string{"wp-config", "web.config", "id_rsa", "id_ed25519", "id_dsa", "authorized_keys", "credentials.json",
	"accesstokens.json", "client_secret", "aws-secret", "aws.env.", "_.env.", "/.env", "/%2eenv", "/.%2e",
	"secrets.yml", "database.yml", "databases.yml", "parameters.yml", "laravel.log", "debug.log", "error.log",
	"v2/_catalog", "boaform/", "actuator/", "telescope/", "invokefunction", "etc/passwd", "etc/shadow",
	"etc/env.php", "etc/local.xml", "proc/self", "web-inf/", "meta-inf/", "phpinfo", "settings.php"}

const (
	pathStatic = pathSeparator + 1 + iota
	pathAuth
	pathBulk
	pathUpload
	pathRPC
	pathAdmin
	pathDebug
	pathMetrics
	pathSensitiveSuffix
	pathSensitiveComposite
	pathSensitiveContains
	pathComment
	pathHidden
	pathKnownDir
	pathKnownEnd
	pathDynamic
	pathDoubleSlash
)

func wholePathMask() *ragel.LiteralMask {
	patterns := []miniMaskACPat{
		{pathWireAnomaly, "%ef%bc%8f"}, {pathWireAnomaly, "/..%2f"},
		{pathWireAnomaly, "%2e%2e%2f"}, {pathWireAnomaly, "%00"},
		{pathWireAnomaly, "%e2%88%95"}, {pathWireAnomaly, "..%5c"},
		{pathWireAnomaly, "/..;/"}, {pathWireAnomaly, "/.;/"},
		{pathDoubleSlash, "//"}, {pathWirePercent, "%"}, {pathSeparator, ";"}, {pathSeparator, "%3b"},
	}
	for _, t := range hppPercentPatterns {
		if t.bit == hppOverlong {
			patterns = append(patterns, miniMaskACPat{pathWireAnomaly, t.lit})
		}
	}
	patterns = append(patterns, pathPrivilegeSpecs...)
	for i, g := range [][]string{pathStaticWords, pathAuthWords, pathBulkWords, pathUploadWords, pathRPCWords, pathAdminWords, pathDebugWords, pathMetricsWords, pathSensitiveSuffixWords, pathSensitiveCompositeWords, pathSensitiveContainsWords, {"/**/"}, {"/."}, {"/.well-known/"}, {"/.well-known"}, {".php", ".jsp", ".jspx", ".asp", ".aspx", ".ashx"}} {
		for _, word := range g {
			patterns = append(patterns, miniMaskACPat{pathStatic + i, word})
		}
	}
	return newMiniMaskAC(patterns).LiteralMask
}

const (
	pathScheme ragel.Class = 1 << iota
	pathEscapedScheme
	pathIPv6Left
	pathIPv6Right
	pathHexHost
	pathParent
	pathFiles
	pathTemporary
	pathUploadDirectory
	pathHTTPScheme
)
const (
	pathDirectory ragel.FactID = 1 + iota
	pathHasFiles
	pathUploadContext
	pathEmbedded
)

func compileSegmentSchema() ragel.Schema {
	var s ragel.Schema
	words := func(class ragel.Class, match ragel.WordMatch, values ...string) {
		for _, v := range values {
			s.Words = append(s.Words, ragel.Word{ID: ragel.WordID(len(s.Words) + 1), Text: v, FoldASCII: true, Match: match, Class: class})
		}
	}
	words(pathScheme|pathHTTPScheme, ragel.WordExact, "http:", "https:")
	words(pathScheme, ragel.WordExact, "gopher:", "dict:", "file:", "ftp:", "tftp:", "ldap:", "ldaps:", "rmi:", "phar:", "expect:")
	words(pathEscapedScheme, ragel.WordPrefix, "http%3a", "https%3a", "gopher%3a", "dict%3a", "file%3a")
	words(pathIPv6Left, ragel.WordPrefix, "[")
	words(pathIPv6Right, ragel.WordSuffix, "]")
	words(pathHexHost, ragel.WordPrefix, "0x")
	words(pathParent, ragel.WordExact, "..")
	words(pathUploadDirectory, ragel.WordExact, "upload", "uploads")
	words(pathFiles, ragel.WordExact, "files")
	words(pathTemporary, ragel.WordExact, "tmp")
	s.Grammar.Rules = []ragel.Production{
		ragel.When(pathDirectory, ragel.InRole(ragel.PathDirectory)),
		{ID: pathHasFiles, Export: true, Test: ragel.AllOf(ragel.Ref(pathDirectory), ragel.HasClass(pathFiles))},
		{ID: pathUploadContext, Export: true, Test: ragel.AllOf(ragel.Ref(pathDirectory), ragel.AnyOf(
			ragel.HasClass(pathUploadDirectory), ragel.AllOf(ragel.Prior(pathHasFiles), ragel.HasClass(pathTemporary))))},
		ragel.When(pathEmbedded, ragel.AllOf(ragel.Ref(pathDirectory), ragel.HasClass(pathScheme|pathEscapedScheme))),
	}
	return s
}

type httpPathProjection struct {
	proxy          bool
	facts          ragel.PathFacts
	upload, normal scalarProof
}

var dotlessAlphabet = ragel.BuildByteSetMask("/ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")

// Once per path, independent of segment count. Require complete path
// facts even if a consumer has only one segment on hand.
func (s *httpWireIntegrityState) simplePath() bool {
	p := &s.path.facts
	return p.Bytes > 0 && p.Bytes == len(s.reqPath) && p.Bytes <= 512 && s.reqPath[0] == '/' &&
		p.Seen&(1<<pathDoubleSlash) == 0 && p.Mask[2]|p.Mask[3]|p.Mask[0]&^dotlessAlphabet[0]|p.Mask[1]&^dotlessAlphabet[1] == 0
}

func (p *httpPathProjection) protocol(dst *httpProtocolFlags, f *httpPathFlagIDs) {
	v := &p.facts
	set := func(id ragel.FlagID) { dst[id>>6] |= 1 << (id & 63) }
	if v.Last&(1<<pathStatic) != 0 {
		set(f.staticExt)
	}
	if v.Seen&(1<<pathAuth) != 0 {
		set(f.authLogin)
	}
	if v.Seen&(1<<pathBulk) != 0 {
		set(f.bulkExport)
	}
	if v.Seen&(1<<pathUpload) != 0 {
		set(f.upload)
	}
	if v.Seen&(1<<pathRPC) != 0 {
		set(f.webhookRPC)
	}
	if v.Seen&(1<<pathAdmin) != 0 {
		set(f.admin)
	}
	if v.Seen&(1<<pathDebug) != 0 {
		set(f.debugProbe)
	}
	if v.Seen&(1<<pathMetrics) != 0 {
		set(f.debugMetrics)
	}
	if v.Seen&(1<<pathComment) != 0 {
		set(f.commentGap)
	}
	known := v.Counts[1]
	if v.WindowLast&(1<<pathKnownEnd) != 0 {
		known++
	}
	if v.Counts[0] > known || v.WindowLast&(1<<pathSensitiveSuffix|1<<pathSensitiveComposite) != 0 ||
		v.WindowSeen&(1<<pathSensitiveContains) != 0 {
		set(f.sensitive)
	}
}

// Each directory occurrence is classified once. Only the final filename
// proof needs to consume the projected byte set and upload context.
func (p *httpPathProjection) commit(v ragel.PathFacts, raw []byte, screen bool) {
	p.facts = v
	if !screen || len(raw) < 4 || len(raw) > 512 || raw[0] != '/' {
		return
	}
	if len(raw) >= 10 && v.Exports&(1<<(pathUploadContext-1)) != 0 {
		if p.proxy {
			raw = raw[1:]
		}
		p.upload = uploadFilenameMasked(raw, false, &v.Mask)
	}
}

func pathBase64Candidate(seg *ragel.PathSegment) bool {
	n := seg.End - seg.Start
	return n >= 12 && n <= 2048 && seg.EncodedText && (seg.Padded || seg.Tags&(pathB64Upper|pathB64Lower) == pathB64Upper|pathB64Lower)
}

func hostAuthoritySegment(b []byte, e *ragel.PathSegment) bool {
	if len(b) < 4 {
		return false
	}
	if e.Classes&(pathIPv6Left|pathIPv6Right) == pathIPv6Left|pathIPv6Right && e.Tags&pathColon != 0 {
		return true
	}
	if e.First >= '0' && e.First <= '9' && (e.Tags&pathDot != 0 || e.Classes&pathHexHost != 0) {
		s, r := scoreObfuscatedNumericHost(b)
		return s > 0 || r > 0
	}
	return false
}

// Account for the path in the logical protocol batch. Its flags are
// already final; the remaining regions never receive these bytes.
func (s *requestScan) projected(p *httpPathProjection, ua, body, origin []byte, stats *HTTPScanStats) (pathState, uaState, bodyState, originState *httpProtocolFlags) {
	before := stats.ProtocolCalls
	if len(ua) != 0 || len(body) != 0 || len(origin) != 0 {
		_, uaState, bodyState, originState = s.scan(nil, ua, body, origin, stats)
	}
	if p.facts.Bytes > 0 {
		if stats.ProtocolCalls == before {
			stats.ProtocolCalls++
		}
		stats.ProtocolRegions++
		stats.ProtocolBytes += p.facts.Bytes
		pathState = (*httpProtocolFlags)(&s.flags[0])
		clear(pathState[:])
		p.protocol(pathState, &getRulesEngine().http().pathFlags)
	}
	return
}

// A separately framed path starts with no projected directories. Both
// entry points consume the same segment and whole-path facts.
func normalizePathInto(rawPath, reqBase []byte, reqStr string, tplBuf []byte, pb *httpParamBatch) ([]byte, int, int) {
	var cursor ragel.PathPrefix
	_ = cursor.Reset(pathFields)
	return normalizePathPrefix(rawPath, reqBase, reqStr, tplBuf, pb, &cursor)
}
