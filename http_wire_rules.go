package secvec

import (
	"github.com/yaklang/minirehs"
	"github.com/yaklang/minirehs/ragel"
)

type httpWireFlagIDs struct {
	polyglotMagic                                         ragel.FlagID
	mediaActive, mediaMarkup, mediaScript, mediaEndScript ragel.FlagID
	hostSSRFOrOAST                                        ragel.FlagID
	bodyFormDisp                                          ragel.FlagID
	bodyDispHdr                                           ragel.FlagID
	bodyFilename                                          ragel.FlagID
	bodyRPCQuery                                          ragel.FlagID
	bodyQueryKey                                          ragel.FlagID
	jsonLDContext, jsonLDSchema                           ragel.FlagID
}

type httpRules struct {
	requestProg, respProg, httpWireProg *ragel.Program
	pathFlags                           httpPathFlagIDs
	uaFlags                             httpUAFlagIDs
	respSlots                           [4]ragel.SlotID
	insertInto                          ragel.FlagID
	firstHTML                           ragel.RegID
	httpWireFlags                       httpWireFlagIDs
}

// Only related rules share an input. The request regions are separate batch
// lanes, so a path suffix, a UA token or a request body marker cannot match
// across a boundary. Response-only evidence has its own program.
func compileHTTPRules() *httpRules {
	r := new(httpRules)
	compile := func(mods ...ragel.Module) *ragel.Program {
		p, err := ragel.CompileMergedWithOptions(nil, mods...)
		if err != nil {
			panic(err)
		}
		if p.Info().NumAlwaysOn != 0 {
			panic("secvec: ungated HTTP pattern")
		}
		return p
	}
	r.requestProg = compile(
		ragel.ModuleFunc{ModuleName: "http_uri", Build: r.registerPath},
		ragel.ModuleFunc{ModuleName: "http_sensitive_path", Build: r.registerSensitivePath},
		ragel.ModuleFunc{ModuleName: "http_user_agent", Build: r.registerUA},
		ragel.ModuleFunc{ModuleName: "http_origin", Build: r.registerOrigin},
		ragel.ModuleFunc{ModuleName: "http_content", Build: r.registerContent},
	)
	r.respProg = compile(
		ragel.ModuleFunc{ModuleName: "http_response_format", Build: r.registerResponseFormat},
		ragel.ModuleFunc{ModuleName: "http_response_evidence", Build: r.registerResponse},
	)
	r.httpWireProg = compile(ragel.ModuleFunc{ModuleName: "http_mime", Build: r.registerWire})
	return r
}

func (r *httpRules) registerWire(b *ragel.Builder) {
	f := &r.httpWireFlags
	f.polyglotMagic = b.Flag("hw_polyglot_magic")
	b.RuleFlag(f.polyglotMagic, b.Lit("<?"))
	b.RuleFlag(f.polyglotMagic, b.Lit("<%"))
	b.RuleFlag(f.polyglotMagic, ciLitGroupNoGate(b, "<script", "<svg", "<!entity", "${jndi:", "__halt_compiler"))
	// Two-byte prefixes collide frequently in compressed data. Require
	// either a strong marker or corroboration in this exact part.
	f.mediaActive = b.Flag("hw_media_active")
	f.mediaMarkup = b.Flag("hw_media_markup")
	f.mediaScript = b.Flag("hw_media_script")
	f.mediaEndScript = b.Flag("hw_media_end_script")
	b.RuleFlag(f.mediaActive, b.GuardNextInSet(ragel.BuildByteSetMask(" \t\r\n"), b.LitI("<?php")))
	b.RuleFlag(f.mediaActive, ciLitGroupNoGate(b, "${jndi:", "__halt_compiler(", "<%@ page", "<%@page"))
	b.RuleFlag(f.mediaMarkup, ciLitGroupNoGate(b, "<svg", "<!entity", "<?php", "<%=", "<?="))
	b.RuleFlag(f.mediaScript, b.GuardNextInSet(ragel.BuildByteSetMask("> /\t\r\n"), b.LitI("<script")))
	b.RuleFlag(f.mediaEndScript, b.LitI("</script>"))
}

func (r *httpRules) registerOrigin(b *ragel.Builder) {
	f := &r.httpWireFlags
	f.hostSSRFOrOAST = b.Flag("hw_host_ssrf_oast")
	b.RuleFlag(f.hostSSRFOrOAST, oastLabel(b))
	b.RuleFlag(f.hostSSRFOrOAST, ciLitGroupNoGate(b,
		"169.254.", "100.100.100.200", "metadata.google", "oastify.com", "interact.sh", "burpcollaborator", "dnslog.",
	))
}

// Keep the predicate byte-only so a flag-only scan and the general
// ActionCtx dispatcher see the same input and match boundaries.
func httpRuleFlagIf(b *ragel.Builder, id ragel.FlagID, e ragel.Expr, test func([]byte, int, int) bool) {
	if gate, ok := any(b).(interface {
		RuleFlagIf(ragel.FlagID, ragel.Expr, func([]byte, int, int) bool)
	}); ok {
		gate.RuleFlagIf(id, e, test)
		return
	}
	b.OnMatch(e, func(c *ragel.ActionCtx) {
		if test(c.TrackBytes(), c.MatchStart(), c.MatchEnd()) {
			c.SetFlag(id)
		}
	})
}

func (r *httpRules) registerContent(b *ragel.Builder) {
	f := &r.httpWireFlags
	f.jsonLDContext = b.Flag("http_jsonld_context")
	b.RuleFlag(f.jsonLDContext, b.Lit("\"@context\""))
	f.jsonLDSchema = b.Flag("http_jsonld_schema")
	b.RuleFlag(f.jsonLDSchema, ciLitGroupNoGate(b, "schema.org", "w3.org/ns/"))
	f.bodyFormDisp = b.Flag("hw_body_form_disp")
	b.RuleFlag(f.bodyFormDisp, b.LitI("content-disposition: form-data"))
	f.bodyDispHdr = b.Flag("hw_body_disp_hdr")
	httpRuleFlagIf(b, f.bodyDispHdr, b.LitI("content-disposition:"), func(_ []byte, _, end int) bool {
		return end <= 512
	})
	f.bodyFilename = b.Flag("hw_body_filename")
	b.RuleFlag(f.bodyFilename, b.LitI("filename="))
	f.bodyRPCQuery = b.Flag("hw_body_rpc_query")
	b.RuleFlag(f.bodyRPCQuery, ciLitGroupNoGate(b,
		"\"jsonrpc\"", "\"query\":\"query", "\"query\":\"mutation", "\"query\": \"query", "\"operationname\"",
	))
	f.bodyQueryKey = b.Flag("hw_body_query_key")
	b.RuleFlag(f.bodyQueryKey, b.LitI("\"query\""))
}

func (r *httpRules) registerResponseFormat(b *ragel.Builder) {
	r.insertInto = b.Flag("http_sql_insert")
	b.RuleFlag(r.insertInto, b.LitI("insert into "))
	r.firstHTML = b.Reg("http_first_html_end")
	b.OnMatch(ciLitGroupNoGate(b, "<head", "<body"), func(c *ragel.ActionCtx) {
		if c.Reg(r.firstHTML) == 0 {
			c.SetReg(r.firstHTML, int32(c.MatchEnd()))
		}
	})
}

func (r *httpRules) registerResponse(b *ragel.Builder) {
	slots := &r.respSlots
	slots[0] = b.Slot("resp_stack_sql")
	slots[1] = b.Slot("resp_secret")
	slots[2] = b.Slot("resp_dir_list")
	slots[3] = b.Slot("resp_cmd_echo")
	b.RuleCount(slots[0], 1, b.Re(`(?:sql syntax|mysql_fetch|ora-[0-9]{4,5}|postgresql query failed|sqlstate\[|sqlite3::|unclosed quotation mark|syntax error at or near|traceback \(most recent call last\)|exception in thread|at java\.|at org\.springframework|referenceerror:|typeerror:|syntaxerror:|fatal error:|stack trace:|panic: runtime error)`, minirehs.FlagCaseless))
	b.RuleCount(slots[1], 1, b.Re(`(?:-----begin (?:rsa |ec |openssh )?private key|akia[0-9a-z]{8,}|aws_secret_access_key|aws_access_key_id|db_password\s*=|database_url\s*=|redis_password|api_secret|jwt_secret|"private_key"\s*:)`, minirehs.FlagCaseless))
	b.RuleCount(slots[2], 1, b.Re(`(?:index of /|<title>\s*index of|parent directory</a>|directory listing for /)`, minirehs.FlagCaseless))
	b.RuleCount(slots[3], 1, b.Re(`(?:uid=[0-9]+|gid=[0-9]+|groups=[0-9]+|root:x:0:0:|daemon:x:|/bin/bash|/sbin/nologin|windows ip configuration|volume serial number|directory of c:\\)`, minirehs.FlagCaseless))
}

func (r *httpRules) registerPath(b *ragel.Builder) {
	flags := httpPathFlagIDs{
		commentGap:   b.Flag("path_comment_gap"),
		staticExt:    b.Flag("path_static_ext"),
		authLogin:    b.Flag("path_auth_login"),
		bulkExport:   b.Flag("path_bulk_export"),
		upload:       b.Flag("path_upload"),
		webhookRPC:   b.Flag("path_webhook_rpc"),
		admin:        b.Flag("path_admin"),
		debugProbe:   b.Flag("path_debug_probe"),
		debugMetrics: b.Flag("path_debug_metrics"),
	}
	httpRuleFlagIf(b, flags.staticExt, ciLitGroupNoGate(b,
		".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map", ".webp",
	), func(data []byte, _, end int) bool { return end == len(data) })
	b.RuleFlag(flags.authLogin, ciLitGroupNoGate(b,
		"/login", "/signin", "/sign-in", "/oauth", "/sso", "/auth/", "/authenticate", "/token", "/mfa", "/2fa", "/session",
	))
	b.RuleFlag(flags.bulkExport, ciLitGroupNoGate(b,
		"/export", "/backup", "/dump", "/download/all", "/batch-download", ".sql", ".csv", ".tar.gz", ".bak",
	))
	b.RuleFlag(flags.upload, ciLitGroupNoGate(b,
		"/upload", "/avatar", "/import", "/attachment", "/media",
	))
	b.RuleFlag(flags.webhookRPC, ciLitGroupNoGate(b,
		"/webhook", "/callback", "/notify", "/rpc", "/jsonrpc", "/graphql", "/mcp", "/grpc",
	))
	b.RuleFlag(flags.admin, ciLitGroupNoGate(b,
		"/admin", "/manage", "/console", "/internal", "/system", "/settings", "/config",
		"/role", "/permission", ".php", ".jsp", ".asp", ".aspx", "/cgi-bin",
	))
	b.RuleFlag(flags.debugProbe, ciLitGroupNoGate(b,
		"/.env", "/.git", "/actuator", "/swagger", "/openapi", "/api-docs",
		"/debug", "/phpinfo", "/server-status", "/pprof", "/heapdump", "/trace",
	))
	b.RuleFlag(flags.debugMetrics, ciLitGroupNoGate(b,
		"/metrics", "/.well-known",
	))
	b.RuleFlag(flags.commentGap, b.Lit("/**/"))
	r.pathFlags = flags
}

// Preserve the legacy 256-byte path inspection window and the exemption
// for the well-known directory. The one-byte "~" suffix is checked at EOF.
func (r *httpRules) registerSensitivePath(b *ragel.Builder) {
	id := b.Flag("path_sensitive")
	r.pathFlags.sensitive = id
	httpRuleFlagIf(b, id, b.Lit("/."), func(data []byte, _, end int) bool {
		if end > 256 {
			return false
		}
		const known = "well-known"
		tail := data[end:min(len(data), 256)]
		return !httpHasPrefixFold(tail, known) ||
			(len(tail) > len(known) && tail[len(known)] != '/')
	})
	atEnd := func(data []byte, _, end int) bool { return end == min(len(data), 256) }
	httpRuleFlagIf(b, id, ciLitGroupNoGate(b, ".env", ".bak", ".swp", ".old", ".save", ".pem", ".key", ".tfvars", ".sql"), atEnd)
	httpRuleFlagIf(b, id, ciLitGroupNoGate(b, ".tfvars.json", ".sql.gz", ".sql.zip", ".sqlite"), atEnd)
	httpRuleFlagIf(b, id, ciLitGroupNoGate(b,
		"wp-config", "web.config", "id_rsa", "id_ed25519", "id_dsa", "authorized_keys", "credentials.json",
		"accesstokens.json", "client_secret", "aws-secret", "aws.env.", "_.env.", "/.env", "/%2eenv", "/.%2e",
		"secrets.yml", "database.yml", "databases.yml", "parameters.yml", "laravel.log", "debug.log", "error.log",
		"v2/_catalog", "boaform/", "actuator/", "telescope/", "invokefunction", "etc/passwd", "etc/shadow",
		"etc/env.php", "etc/local.xml", "proc/self", "web-inf/", "meta-inf/", "phpinfo", "settings.php",
	), func(_ []byte, _, end int) bool { return end <= 256 })
}

func (r *httpRules) registerUA(b *ragel.Builder) {
	flags := httpUAFlagIDs{
		scannerTool:   b.Flag("ua_scanner"),
		aiOrCLIAgent:  b.Flag("ua_agent"),
		sdkClient:     b.Flag("ua_sdk"),
		mozilla5:      b.Flag("ua_mozilla"),
		browserEngine: b.Flag("ua_browser_eng"),
	}
	b.RuleFlag(flags.scannerTool, ciLitGroupNoGate(b,
		"sqlmap", "nuclei", "nikto", "nmap", "masscan", "zgrab", "gobuster", "dirbuster",
		"ffuf", "wfuzz", "feroxbuster", "xray", "awvs", "burp", "acunetix", "nessus",
	))
	b.RuleFlag(flags.aiOrCLIAgent, ciLitGroupNoGate(b,
		"claude", "gpt", "agent", "mcp", "langchain", "python-httpx", "python-requests",
		"aiohttp", "go-http-client", "curl/", "wget/",
	))
	b.RuleFlag(flags.sdkClient, ciLitGroupNoGate(b,
		"okhttp", "axios/", "prometheus/", "kube-probe/",
	))
	b.RuleFlag(flags.mozilla5, b.LitI("mozilla/5.0"))
	b.RuleFlag(flags.browserEngine, ciLitGroupNoGate(b,
		"applewebkit", "gecko", "chrome/", "firefox/", "safari/", "edg/",
	))
	r.uaFlags = flags
}

func httpHasPrefixFold(s []byte, p string) bool {
	if len(s) < len(p) {
		return false
	}
	for i := 0; i < len(p); i++ {
		if asciiLowerLUT[s[i]] != asciiLowerLUT[p[i]] {
			return false
		}
	}
	return true
}

func httpHasSuffixFold(s []byte, suf string) bool {
	if len(s) < len(suf) {
		return false
	}
	off := len(s) - len(suf)
	for i := 0; i < len(suf); i++ {
		if asciiLowerLUT[s[off+i]] != asciiLowerLUT[suf[i]] {
			return false
		}
	}
	return true
}
