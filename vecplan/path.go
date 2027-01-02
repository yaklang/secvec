package vecplan

import "github.com/yaklang/minirehs/ragel"

const (
	PathWireAnomaly = iota
	PathPrivilege
	PathWirePercent
	PathSeparator
)

const (
	PathStatic = PathSeparator + 1 + iota
	PathAuth
	PathBulk
	PathUpload
	PathRPC
	PathAdmin
	PathDebug
	PathMetrics
	PathSensitiveSuffix
	PathSensitiveComposite
	PathSensitiveContains
	PathComment
	PathHidden
	PathKnownDir
	PathKnownEnd
	PathDynamic
	PathDoubleSlash
	PathPrivateTarget
	PathBackslashKey
)

const (
	PathScheme ragel.Class = 1 << iota
	PathEscapedScheme
	PathIPv6Left
	PathIPv6Right
	PathHexHost
	PathParent
	PathFiles
	PathTemporary
	PathUploadDirectory
	PathHTTPScheme
)
const (
	PathDirectory ragel.FactID = 1 + iota
	PathHasFiles
	PathUploadContext
	PathEmbedded
)

func SegmentSchema() ragel.Schema {
	var s ragel.Schema
	words := func(class ragel.Class, match ragel.WordMatch, values ...string) {
		for _, v := range values {
			s.Words = append(s.Words, ragel.Word{ID: ragel.WordID(len(s.Words) + 1), Text: v, FoldASCII: true, Match: match, Class: class})
		}
	}
	words(PathScheme|PathHTTPScheme, ragel.WordExact, "http:", "https:")
	words(PathScheme, ragel.WordExact, "gopher:", "dict:", "file:", "ftp:", "tftp:", "ldap:", "ldaps:", "rmi:", "phar:", "expect:")
	words(PathEscapedScheme, ragel.WordPrefix, "http%3a", "https%3a", "gopher%3a", "dict%3a", "file%3a")
	words(PathIPv6Left, ragel.WordPrefix, "[")
	words(PathIPv6Right, ragel.WordSuffix, "]")
	words(PathHexHost, ragel.WordPrefix, "0x")
	words(PathParent, ragel.WordExact, "..")
	words(PathUploadDirectory, ragel.WordExact, "upload", "uploads")
	words(PathFiles, ragel.WordExact, "files")
	words(PathTemporary, ragel.WordExact, "tmp")
	s.Grammar.Rules = []ragel.Production{
		ragel.When(PathDirectory, ragel.InRole(ragel.PathDirectory)),
		{ID: PathHasFiles, Export: true, Test: ragel.AllOf(ragel.Ref(PathDirectory), ragel.HasClass(PathFiles))},
		{ID: PathUploadContext, Export: true, Test: ragel.AllOf(ragel.Ref(PathDirectory), ragel.AnyOf(
			ragel.HasClass(PathUploadDirectory), ragel.AllOf(ragel.Prior(PathHasFiles), ragel.HasClass(PathTemporary))))},
		ragel.When(PathEmbedded, ragel.AllOf(ragel.Ref(PathDirectory), ragel.HasClass(PathScheme|PathEscapedScheme))),
	}
	return s
}

// Protocol flags and the segmented cursor share these declarations.
// Only the path cursor sees the path in the production request pipeline.
func PathStaticWords() []string {
	return []string{".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map", ".webp"}
}
func PathAuthWords() []string {
	return []string{"/login", "/signin", "/sign-in", "/oauth", "/sso", "/auth/", "/authenticate", "/token", "/mfa", "/2fa", "/session"}
}
func PathBulkWords() []string {
	return []string{"/export", "/backup", "/dump", "/download/all", "/batch-download", ".sql", ".csv", ".tar.gz", ".bak"}
}
func PathUploadWords() []string {
	return []string{"/upload", "/avatar", "/import", "/attachment", "/media"}
}
func PathRPCWords() []string {
	return []string{"/webhook", "/callback", "/notify", "/rpc", "/jsonrpc", "/graphql", "/mcp", "/grpc"}
}
func PathAdminWords() []string {
	return []string{"/admin", "/manage", "/console", "/internal", "/system", "/settings", "/config",
		"/role", "/permission", ".php", ".jsp", ".asp", ".aspx", "/cgi-bin"}
}
func PathDebugWords() []string {
	return []string{"/.env", "/.git", "/actuator", "/swagger", "/openapi", "/api-docs",
		"/debug", "/phpinfo", "/server-status", "/pprof", "/heapdump", "/trace"}
}
func PathMetricsWords() []string { return []string{"/metrics", "/.well-known"} }
func PathSensitiveSuffixWords() []string {
	return []string{".env", ".bak", ".swp", ".old", ".save", ".pem", ".key", ".tfvars", ".sql"}
}
func PathSensitiveCompositeWords() []string {
	return []string{".tfvars.json", ".sql.gz", ".sql.zip", ".sqlite"}
}
func PathSensitiveContainsWords() []string {
	return []string{"wp-config", "web.config", "id_rsa", "id_ed25519", "id_dsa", "authorized_keys", "credentials.json",
		"accesstokens.json", "client_secret", "aws-secret", "aws.env.", "_.env.", "/.env", "/%2eenv", "/.%2e",
		"secrets.yml", "database.yml", "databases.yml", "parameters.yml", "laravel.log", "debug.log", "error.log",
		"v2/_catalog", "boaform/", "actuator/", "telescope/", "invokefunction", "etc/passwd", "etc/shadow",
		"etc/env.php", "etc/local.xml", "proc/self", "web-inf/", "meta-inf/", "phpinfo", "settings.php"}
}

func OverlongSpellings() [9]string {
	return [9]string{"%c0%af", "%e0%80%af", "%f0%80%80%af", "%c0%ae", "%u0027", "%u0022", "%u002f", "%u003c", "%u005c"}
}

var pathPrivilegeSpecs = []ragel.LiteralBit{
	{Bit: PathPrivilege, Text: ";admin=true"}, {Bit: PathPrivilege, Text: ";admin=1"},
	{Bit: PathPrivilege, Text: ";is_admin=true"}, {Bit: PathPrivilege, Text: ";role=admin"},
}
var pathPrivilegeTokens = compilePathMask(pathPrivilegeSpecs)

// DecodedPrivilege is restricted to the independently decoded view.
func DecodedPrivilege(data []byte) bool {
	lo, _ := pathPrivilegeTokens.Matches(data)
	return lo&(1<<PathPrivilege) != 0
}

func compilePathMask(spec []ragel.LiteralBit) *ragel.LiteralMask {
	p, err := ragel.CompileLiteralMask(spec)
	if err != nil {
		panic(err)
	}
	return p
}

// WholePathMask returns the shared immutable automaton for the raw path.
func WholePathMask() *ragel.LiteralMask { return wholePathMask }

// WirePathAlertMask returns the minimal automaton for observeTargetWire's
// wire anomaly / matrix-privilege bits (all patterns require '%' or ';').
func WirePathAlertMask() *ragel.LiteralMask { return wirePathAlertMask }

// UploadDirHintMask returns the minimal automaton for detecting candidate
// PathUploadContext directory names ("upload", "files") on target paths.
func UploadDirHintMask() *ragel.LiteralMask { return uploadDirHintMask }

var wirePathAlertMask = func() *ragel.LiteralMask {
	patterns := []ragel.LiteralBit{
		{Bit: PathWireAnomaly, Text: "%ef%bc%8f"}, {Bit: PathWireAnomaly, Text: "/..%2f"},
		{Bit: PathWireAnomaly, Text: "%2e%2e%2f"}, {Bit: PathWireAnomaly, Text: "%00"},
		{Bit: PathWireAnomaly, Text: "%e2%88%95"}, {Bit: PathWireAnomaly, Text: "..%5c"},
		{Bit: PathWireAnomaly, Text: "/..;/"}, {Bit: PathWireAnomaly, Text: "/.;/"},
		{Bit: PathWirePercent, Text: "%"}, {Bit: PathSeparator, Text: ";"}, {Bit: PathSeparator, Text: "%3b"},
	}
	for _, t := range OverlongSpellings() {
		patterns = append(patterns, ragel.LiteralBit{Bit: PathWireAnomaly, Text: t})
	}
	patterns = append(patterns, pathPrivilegeSpecs...)
	return compilePathMask(patterns)
}()

var uploadDirHintMask = compilePathMask([]ragel.LiteralBit{
	{Bit: 0, Text: "upload"},
	{Bit: 1, Text: "files"},
})

var wholePathMask = func() *ragel.LiteralMask {
	patterns := []ragel.LiteralBit{
		{Bit: PathWireAnomaly, Text: "%ef%bc%8f"}, {Bit: PathWireAnomaly, Text: "/..%2f"},
		{Bit: PathWireAnomaly, Text: "%2e%2e%2f"}, {Bit: PathWireAnomaly, Text: "%00"},
		{Bit: PathWireAnomaly, Text: "%e2%88%95"}, {Bit: PathWireAnomaly, Text: "..%5c"},
		{Bit: PathWireAnomaly, Text: "/..;/"}, {Bit: PathWireAnomaly, Text: "/.;/"},
		{Bit: PathDoubleSlash, Text: "//"}, {Bit: PathWirePercent, Text: "%"}, {Bit: PathSeparator, Text: ";"}, {Bit: PathSeparator, Text: "%3b"},
	}
	for _, t := range OverlongSpellings() {
		patterns = append(patterns, ragel.LiteralBit{Bit: PathWireAnomaly, Text: t})
	}
	patterns = append(patterns, pathPrivilegeSpecs...)
	groups := [...][]string{
		PathStatic: PathStaticWords(), PathAuth: PathAuthWords(), PathBulk: PathBulkWords(),
		PathUpload: PathUploadWords(), PathRPC: PathRPCWords(), PathAdmin: PathAdminWords(),
		PathDebug: PathDebugWords(), PathMetrics: PathMetricsWords(),
		PathSensitiveSuffix: PathSensitiveSuffixWords(), PathSensitiveComposite: PathSensitiveCompositeWords(),
		PathSensitiveContains: PathSensitiveContainsWords(), PathComment: {"/**/"}, PathHidden: {"/."},
		PathKnownDir: {"/.well-known/"}, PathKnownEnd: {"/.well-known"},
		PathDynamic: {".php", ".jsp", ".jspx", ".asp", ".aspx", ".ashx"},
	}
	for bit, group := range groups {
		for _, word := range group {
			patterns = append(patterns, ragel.LiteralBit{Bit: bit, Text: word})
		}
	}
	for _, word := range PrivateTargetSuffixes(true) {
		patterns = append(patterns, ragel.LiteralBit{Bit: PathPrivateTarget, Text: word})
	}
	for _, word := range BackslashKeySuffixes() {
		patterns = append(patterns, ragel.LiteralBit{Bit: PathBackslashKey, Text: word})
	}
	return compilePathMask(patterns)
}()
