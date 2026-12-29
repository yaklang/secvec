//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// Pure single-pass C99 passive LiteralMask bits (evaluated in-band during C99
// Teddy/AC scanning; never alters ZeroDecisionEffects).
const (
	lexDotDot = iota
	lexSpaceDot
	lexSemiDot
	lexDoubleDash
	lexDoubleQuote
	lexProtoSep
	lexSemiSpace
	lexSemiDash
	lexBslashDotDot
	lexEscLF
	lexPctCRLF
	lexPctMakoOpen
	lexMyBatisDirect
	lexMyBatisIf
	lexMyBatisAt
	lexSysParen
	lexAtTypeClass
	lexPct25
	lexHeaderSpoof
	lexUploadConfig
	lexUploadExcerpt
	lexServerScript
	lexResPathDanger
	lexResPathProtoRel
	lexObjTmplDanger
	lexScalarTmplDanger
	lexCmdRecordDanger
	lexCookieNameTok
	lexPugExt
	lexQueryOp
)

var fieldLexMask = func() *ragel.LiteralMask {
	var spec []ragel.LiteralBit
	add := func(bit int, terms ...string) {
		for _, t := range terms {
			spec = append(spec, ragel.LiteralBit{Bit: bit, Text: t})
		}
	}
	add(lexDotDot, "..")
	add(lexSpaceDot, " .")
	add(lexSemiDot, ";.")
	add(lexDoubleDash, "--")
	add(lexDoubleQuote, "''")
	add(lexProtoSep, "://")
	add(lexSemiSpace, "; ")
	add(lexSemiDash, ";--", "; --")
	add(lexBslashDotDot, `\..`)
	add(lexEscLF, `\n`)
	add(lexPctCRLF, "%0d", "%0a")
	add(lexPctMakoOpen, "%3c%25def", "%3c%25call")
	add(lexMyBatisDirect, "#{", "<include", "<selectkey")
	add(lexMyBatisIf, "#if(")
	add(lexMyBatisAt, "@{")
	add(lexSysParen, "system (")
	add(lexAtTypeClass, "@type", "@class")
	add(lexPct25, "%25")
	add(lexHeaderSpoof,
		"transfer-encoding:", "content-length:", "host :", "host\t:",
		":method:", ":authority:", ":path:", ":scheme:", ":setting:", ":rst-stream:",
	)
	add(lexUploadConfig,
		"php_value", "php_admin_value", "php_flag", "php_admin_flag",
		"addhandler application/x-httpd-php", "addtype application/x-httpd-php",
		"sethandler application/x-httpd-php", "forcetype application/x-httpd-php",
		"auto_prepend_file", "auto_append_file", "allow_url_include",
		"options +includes", "scriptprocessor=", "validaterequest=\"false\"",
	)
	add(lexUploadExcerpt,
		"content-disposition:", "filename=", "upload_progress",
	)
	add(lexServerScript,
		"<?php", "<?=", "<%@", "<%!", "<script runat=",
		"eval($_", "system($_", "passthru($_", "shell_exec($_", "assert($_",
		"runtime.getruntime().exec", "processbuilder",
	)
	add(lexResPathDanger,
		"/etc/passwd", "/etc/shadow", "/etc/hosts", "/etc/group", "/etc/issue",
		"/proc/self/", "/proc/1/", "win.ini", "boot.ini", "system32/",
		"web-inf/", "meta-inf/", ".htaccess", ".htpasswd", ".user.ini",
		"/web.config", "\\web.config", "/.env", "\\.env", ".git/config", "id_rsa", "id_ed25519",
		"php://", "phar://", "expect://", "file:///", "jar:http", "netdoc:",
		"zip://", "compress.zlib://", "data://",
	)
	add(lexResPathProtoRel, "gopher://", "dict://", "ldap://", "ldaps://", "tftp://")
	add(lexObjTmplDanger,
		"!!javax.", "!!java.", "!ruby/object:",
		"!!python/object", "objectdataprovider", "invokertransformer",
		"class.module.classloader", "__proto__", "constructor.prototype",
		"<java>", "<object class=", "<void method=",
	)
	add(lexScalarTmplDanger,
		"{{", "<%", "${", "#{", "*{", "@{",
	)
	add(lexCmdRecordDanger,
		"/bin/sh", "/bin/bash", "cmd.exe", "powershell", "whoami",
		"curl ", "wget ", "nc -", "bash -i", "python -c", "perl -e",
		"$ifs", "xp_cmdshell",
	)
	add(lexCookieNameTok, "filename", "file-name", "file_name")
	add(lexPugExt, ".pug", ".jade")
	add(lexQueryOp, "evalsha ", "script load ", "redis.call(")
	m, err := ragel.CompileLiteralMask(spec)
	if err != nil {
		panic(err)
	}
	return m
}()

// Pure single-pass C99 passive TrackClassifier bits (compiled into cPureDFAMask).
const (
	ancExactInertLink uint64 = 1 << iota
	ancFetchOrPriorityHdr
	ancClientHintShort
	ancCleanContentType
	ancDOSReserved
	ancProtoVer
	ancPlusA
	ancPct2B
	ancTwoCharCmd
	ancDataPharHTTP
	ancFileScheme
	ancHTTPMethodSpace
	ancEyJ
	ancCookieSerPfx
	ancACED
	ancMagicB64
	ancTmpPHP
	ancHTTPPlain
	ancHTTPSPlain
	ancHTTPPct
	ancPct2F2F
	ancPct2F2F2F
	ancSlashSlash
	ancSlashSlashSlash
	ancStartsFence
	ancWrappedSQLPfx
	ancLeadingNulFilter
)

var fieldAnchorClassifier = func() *ragel.TrackClassifier {
	var exprs [27]string
	var prefixMask uint64
	quote := func(s string, fold bool) string {
		var buf []byte
		if fold {
			buf = append(buf, "(?i:"...)
		}
		for i := 0; i < len(s); i++ {
			c := s[i]
			switch c {
			case '\\', '.', '+', '*', '?', '(', ')', '|', '[', ']', '{', '}', '^', '$':
				buf = append(buf, '\\', c)
			default:
				buf = append(buf, c)
			}
		}
		if fold {
			buf = append(buf, ')')
		}
		return string(buf)
	}
	join := func(fold bool, terms ...string) string {
		var out string
		for i, t := range terms {
			if i > 0 {
				out += "|"
			}
			out += quote(t, fold)
		}
		return out
	}
	setExact := func(bit uint8, fold bool, terms ...string) {
		exprs[bit] = join(fold, terms...)
	}
	setPfx := func(bit uint8, fold bool, terms ...string) {
		prefixMask |= uint64(1) << bit
		if exprs[bit] != "" {
			exprs[bit] += "|" + join(fold, terms...)
		} else {
			exprs[bit] = join(fold, terms...)
		}
	}
	setExact(0, false,
		"javascript:;", "javascript:void(0)", "javascript:void(0);",
		"javascript: void(0)", "javascript: void(0);",
		"javascript:void('0')", "javascript:void('0');",
		"javascript: void('0')", "javascript: void('0');",
	)
	setExact(1, false,
		"same-origin", "same-site", "cross-site", "none",
		"cors", "navigate", "no-cors", "websocket",
		"empty", "document", "iframe", "image", "script", "style", "font",
		"?1", "?0", "1", "0",
		"u=0, i", "u=1, i", "u=4, i", "u=0", "u=1", "i",
	)
	setExact(2, false, `""`, "?0", "?1")
	setExact(3, true,
		"application/json; charset=utf-8", "application/json;charset=utf-8",
		"text/html; charset=utf-8", "text/plain; charset=utf-8",
		"application/x-www-form-urlencoded; charset=utf-8",
	)
	setExact(4, false,
		"CON", "PRN", "AUX",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
	)
	setExact(5, true, "http/0.9", "http/1.0", "http/1.2", "http/2.0")
	setPfx(6, true, "+a")
	setPfx(7, true, "%2b")
	setPfx(8, true, "mv ", "cp ", "dd ", "id ", "sh ", "nc ", "rm ", "ls ")
	setPfx(9, true, "data:", "phar:", "http/")
	setPfx(10, true, "file:")
	setPfx(11, true, "get ", "post ", "put ", "delete ", "patch ", "propfind ")
	setPfx(12, false, "eyJ")
	setPfx(13, false, "YTox", "PD", "PH", "PC", "PG", "PK")
	setPfx(14, true, "aced")
	setPfx(15, false, "PD", "PH", "PC", "PG", "PK", "BAh", "UEs", "TVq", "Tzo", "f0V", "YTo", "Czo", "_wE")
	setPfx(15, true, "eyj", "ro0a", "gasv", "aced", "ac ed", "ac-ed", "ac:ed")
	setPfx(16, true, "/tmp/php")
	setPfx(17, true, "http://")
	setPfx(18, true, "https://")
	setPfx(19, true, "http%3a%2f%2f")
	setPfx(20, true, "%2f%2f")
	setPfx(21, true, "%2f%2f%2f")
	setPfx(22, false, "//")
	setPfx(23, false, "///")
	setPfx(24, false, "```")
	setPfx(25, true, "select ", "update ", "delete ", "insert ", "with ", "/*",
		"<selectkey", "<if ", "<where", "<trim ", "<choose", "<foreach ", "<include ", "<![cdata[", "${")
	setPfx(26, true, `\u0000`)

	ac, err := ragel.CompileASCIIClassifier(exprs[:], 1024)
	if err != nil {
		panic(err)
	}
	tc, err := ragel.CompileTrackClassifier(ac, ragel.TrackMaskRaw|ragel.TrackMaskDecoded, prefixMask)
	if err != nil {
		panic(err)
	}
	return tc
}()

// O(1) bounded tail EdgePlan (reads at most last 12 bytes of a track).
const (
	tailEdgeExec uint64 = 1 << iota
	tailEdgePug
	tailEdgePrimaryScript
	tailEdgeSafeStatic
	tailEdgeScriptClose
	tailEdgeUploadTail
)

var fieldTailEdges = func() *ragel.EdgePlan {
	var suf []ragel.Anchor
	add := func(bit uint8, terms ...string) {
		for _, t := range terms {
			suf = append(suf, ragel.Anchor{Bit: bit, Text: t, FoldASCII: true, Mode: ragel.PrefixSOI})
		}
	}
	addSplit := func(bit uint8, pipeList string) {
		for i := 0; i < len(pipeList); {
			j := i
			for j < len(pipeList) && pipeList[j] != '|' {
				j++
			}
			if j > i {
				add(bit, "."+pipeList[i:j])
			}
			i = j + 1
		}
	}
	addSplit(0, fieldplan.ExecSpellings)
	add(1, ".pug", ".jade")
	add(2, ".php", ".phtml", ".jsp", ".jspx", ".jspf", ".asp", ".aspx", ".ashx", ".asmx", ".asax", ".cgi", ".pl", ".sh", ".cfm", ".cfc", ".war", ".vsi")
	add(3, ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".mp3", ".webm")
	add(4, "</script>")
	addSplit(5, fieldplan.TailSpellings)
	add(5, ".bz2", ".orig")
	p, err := ragel.CompileEdges(ragel.EdgeSpec{
		MinWidth: 3,
		MaxWidth: 1 << 20,
		Suffix:   suf,
	})
	if err != nil {
		panic(err)
	}
	return p
}()

var (
	commentSQLPathClassifier = func() *ragel.ASCIIClassifier {
		const (
			gap        = `/\*\*/`
			predicate  = `(?:and|or|xor)` + gap + `[0-9]+(?:=|<>|!=|[<>]=?)[0-9]+`
			projection = `union` + gap + `(?:all` + gap + `)?select` + gap + `[0-9]+(?:,[0-9]+)*`
		)
		c, err := ragel.CompileASCIIClassifier([]string{
			`(?i:/(?:[a-z0-9_-]+/)*[0-9]+` + gap + `(?:` + predicate + `|` + projection + `))`,
		}, 512)
		if err != nil {
			panic(err)
		}
		return c
	}()

	// PercentPlans for multi-view evaluation on RegionOutput.
	viewPctFormKeepNul = ragel.CompilePercentPlan(ragel.PercentOptions{PlusAsSpace: true, AllowMalformed: true, PreserveEscapedNUL: true})
	viewPctLitKeepNul  = ragel.CompilePercentPlan(ragel.PercentOptions{PlusAsSpace: false, AllowMalformed: true, PreserveEscapedNUL: true})
	viewPctFormUTF8    = ragel.CompilePercentPlan(ragel.PercentOptions{PlusAsSpace: true, RequireUTF8: true})
	viewPctLitUTF8     = ragel.CompilePercentPlan(ragel.PercentOptions{PlusAsSpace: false, RequireUTF8: true})
)

func outLexBits(out ragel.RegionOutput, tr ragel.TrackKind) uint64 {
	m, ok := out.Literals(tr).Mask(fieldLexMask)
	if !ok {
		return 0
	}
	return m[0]
}

func outAnchorBits(acts ragel.ActionFacts, tr ragel.TrackKind) uint64 {
	cls, _ := acts.Classes(tr, fieldAnchorClassifier)
	return cls
}

func outTailEdgeBits(out ragel.RegionOutput, tr ragel.TrackKind) uint64 {
	e, ok := out.RescanViews().EvalEdges(tr, fieldTailEdges)
	if !ok {
		return 0
	}
	return e.Suffix
}

var httpMarkupDocPlan = func() *ragel.TagMarkupPlan {
	mustWords := func(words ...string) *ragel.ASCIIClassifier {
		var buf []byte
		buf = append(buf, "(?i:"...)
		for i, s := range words {
			if i > 0 {
				buf = append(buf, '|')
			}
			for j := 0; j < len(s); j++ {
				c := s[j]
				if c == '$' || c == '.' || c == '+' || c == '*' || c == '?' || c == '(' || c == ')' || c == '[' || c == ']' || c == '\\' {
					buf = append(buf, '\\')
				}
				buf = append(buf, c)
			}
		}
		buf = append(buf, ')')
		p, err := ragel.CompileASCIIClassifier([]string{string(buf)}, 512)
		if err != nil {
			panic(err)
		}
		return p
	}
	evAttrs, err := ragel.CompileASCIIClassifier([]string{`(?i:on[a-z]{3,20})`}, 512)
	if err != nil {
		panic(err)
	}
	activeBody, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
		{Bit: 0, Text: "alert("}, {Bit: 0, Text: "prompt("}, {Bit: 0, Text: "confirm("},
		{Bit: 0, Text: "eval("}, {Bit: 0, Text: "document.cookie"}, {Bit: 0, Text: "document.domain"},
		{Bit: 0, Text: "location."}, {Bit: 0, Text: "innerhtml"}, {Bit: 0, Text: "outerhtml"},
		{Bit: 0, Text: "fetch("}, {Bit: 0, Text: "xmlhttprequest"}, {Bit: 0, Text: "src="},
		{Bit: 0, Text: "dangerouslysetinnerhtml"}, {Bit: 0, Text: "v-html"},
	})
	if err != nil {
		panic(err)
	}
	p, err := ragel.CompileTagMarkupPlan(ragel.TagMarkupSpec{
		MaxDepth:             32,
		FlaggedTags:          mustWords("script", "object", "applet"),
		AllowedEventAttrs:    evAttrs,
		AllowedScriptTypes:   mustWords("application/json", "application/ld+json", "text/plain", "text/template", "x-template"),
		TemplateBindAttrs:    mustWords("v-html", "ng-bind-html", "ng-app", "data-ng-app", "x-data", "dangerouslysetinnerhtml"),
		DisallowedAttrValues: attributeActionsTerms,
		DisallowedDocMask:    activeMarkupTerms,
		ActiveBodyMask:       activeBody,
		InlineStyleSpec:      httpCSSDeclSpec,
	})
	if err != nil {
		panic(err)
	}
	return p
}()

var httpDirFilterSpec = func() *ragel.FilterExprSpec {
	mustWords := func(words ...string) *ragel.ASCIIClassifier {
		var buf []byte
		buf = append(buf, "(?i:"...)
		for i, s := range words {
			if i > 0 {
				buf = append(buf, '|')
			}
			for j := 0; j < len(s); j++ {
				c := s[j]
				if c == '$' || c == '.' || c == '+' || c == '*' || c == '?' || c == '(' || c == ')' || c == '[' || c == ']' || c == '\\' {
					buf = append(buf, '\\')
				}
				buf = append(buf, c)
			}
		}
		buf = append(buf, ')')
		p, err := ragel.CompileASCIIClassifier([]string{string(buf)}, 512)
		if err != nil {
			panic(err)
		}
		return p
	}
	scalarDanger, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
		{Bit: 0, Text: `eval "return `}, {Bit: 0, Text: `eval 'return `}, {Bit: 0, Text: "redis.call("},
		{Bit: 0, Text: "evalsha "}, {Bit: 0, Text: "script load "}, {Bit: 0, Text: "'; return "},
		{Bit: 0, Text: "' || '1'=='1"}, {Bit: 0, Text: "' || 1==1"},
	})
	if err != nil {
		panic(err)
	}
	return &ragel.FilterExprSpec{
		SafeOpWords: mustWords(
			"$exists", "$gt", "$gte", "$lt", "$lte", "$in", "$nin", "$all",
			"$not", "$nor", "$eq", "$size", "$type", "$elemmatch", "$and", "$or", "$mod",
		),
		FlaggedOpWords: mustWords(
			"$where", "$eval", "$accumulator", "$function", "$jsonschema", "$unset", "$rename",
		),
		ScopedParentKeys: mustWords(
			"role", "roles", "username", "user_name", "account", "account_id",
			"email", "password", "passwd", "pass", "pwd", "token", "secret", "auth",
			"admin", "is_admin", "permission", "permissions", "scope", "session", "uid", "gid", "login", "owner",
		),
		ScalarMask: scalarDanger,
	}
}()

var primaryScriptExtMask = func() *ragel.LiteralMask {
	var specs []ragel.LiteralBit
	for i := 0; i < len(fieldplan.PrimarySpellings); {
		j := i
		for j < len(fieldplan.PrimarySpellings) && fieldplan.PrimarySpellings[j] != '|' {
			j++
		}
		if j > i {
			specs = append(specs, ragel.LiteralBit{Bit: 0, Text: "." + fieldplan.PrimarySpellings[i:j]})
		}
		i = j + 1
	}
	m, err := ragel.CompileLiteralMask(specs)
	if err != nil {
		panic(err)
	}
	return m
}()

var execExtOnlyMask = func() *ragel.LiteralMask {
	var specs []ragel.LiteralBit
	for i := 0; i < len(fieldplan.ExecSpellings); {
		j := i
		for j < len(fieldplan.ExecSpellings) && fieldplan.ExecSpellings[j] != '|' {
			j++
		}
		if j > i {
			specs = append(specs, ragel.LiteralBit{Bit: 0, Text: fieldplan.ExecSpellings[i:j]})
		}
		i = j + 1
	}
	m, err := ragel.CompileLiteralMask(specs)
	if err != nil {
		panic(err)
	}
	return m
}()

var httpTemplateDocPlan = func() *ragel.DelimTemplatePlan {
	disallowed, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
		{Bit: 0, Text: "__"}, {Bit: 0, Text: "self._template"}, {Bit: 0, Text: "cycler"},
		{Bit: 0, Text: "joiner"}, {Bit: 0, Text: "lipsum"}, {Bit: 0, Text: "namespace"},
		{Bit: 0, Text: "popen"}, {Bit: 0, Text: "os.system"}, {Bit: 0, Text: "subprocess"},
		{Bit: 0, Text: "eval("}, {Bit: 0, Text: "exec("}, {Bit: 0, Text: "system("},
		{Bit: 0, Text: "passthru("}, {Bit: 0, Text: "shell_exec("}, {Bit: 0, Text: "require("},
		{Bit: 0, Text: "child_process"}, {Bit: 0, Text: "process.mainmodule"}, {Bit: 0, Text: "global.process"},
		{Bit: 0, Text: "runtime.getruntime"}, {Bit: 0, Text: "processbuilder"}, {Bit: 0, Text: "freemarker.template.utility"},
		{Bit: 0, Text: "getclass("}, {Bit: 0, Text: "forname("}, {Bit: 0, Text: "newinstance("},
		{Bit: 0, Text: "/etc/passwd"}, {Bit: 0, Text: "/etc/shadow"}, {Bit: 0, Text: "win.ini"},
		{Bit: 0, Text: "cmd.exe"}, {Bit: 0, Text: "/bin/sh"}, {Bit: 0, Text: "/bin/bash"},
		{Bit: 0, Text: "cat /etc"}, {Bit: 0, Text: "whoami"}, {Bit: 0, Text: "alert("},
		{Bit: 0, Text: "javascript:"}, {Bit: 0, Text: "vbscript:"}, {Bit: 0, Text: "onerror="},
		{Bit: 0, Text: "onload="}, {Bit: 0, Text: ";"},
	})
	if err != nil {
		panic(err)
	}
	leadWords, err := ragel.CompileASCIIClassifier([]string{
		`(?i:extends|block|include|mixin|doctype|html|head|body|div|section|article|main|header|footer|nav|aside|ul|ol|li|p|h[1-6]|span|a|form|table|tr|td|th|label|input|button)`,
	}, 512)
	if err != nil {
		panic(err)
	}
	helperWords, err := ragel.CompileASCIIClassifier([]string{
		`(?i:i18n\.tr|\.i18n\.tr|locale\.tr|\.locale\.tr|ctx\.locale\.tr|svg)`,
	}, 256)
	if err != nil {
		panic(err)
	}
	p, err := ragel.CompileDelimTemplatePlan(ragel.DelimTemplateSpec{
		MaxBytes:          16384,
		DisallowedMask:    disallowed,
		SafeBlockKeywords: leadWords,
		HelperLeadWords:   helperWords,
	})
	if err != nil {
		panic(err)
	}
	return p
}()

var httpSQLDocPlan = func() *ragel.SQLStmtPlan {
	mustWords := func(words ...string) *ragel.ASCIIClassifier {
		var buf []byte
		buf = append(buf, "(?i:"...)
		for i, s := range words {
			if i > 0 {
				buf = append(buf, '|')
			}
			for j := 0; j < len(s); j++ {
				c := s[j]
				if c == '.' || c == '$' || c == '+' || c == '*' || c == '?' || c == '(' || c == ')' || c == '[' || c == ']' || c == '\\' {
					buf = append(buf, '\\')
				}
				buf = append(buf, c)
			}
		}
		buf = append(buf, ')')
		p, err := ragel.CompileASCIIClassifier([]string{string(buf)}, 512)
		if err != nil {
			panic(err)
		}
		return p
	}
	lead := mustWords("select", "with", "insert", "update", "delete", "join", "inner", "left")
	forbid, err := ragel.CompileTextVocabulary([]string{
		"sleep", "pg_sleep", "benchmark", "waitfor", "delay",
		"extractvalue", "updatexml", "xmlagg", "xmlrow", "xmltype", "gtid_subset", "st_latfromgeohash",
		"xp_cmdshell", "xp_dirtree", "sp_oacreate", "sp_executesql", "sp_password", "exec", "execute",
		"declare", "grant", "revoke", "drop", "alter", "truncate", "create", "shutdown", "attach", "detach",
		"load_file", "load_extension", "outfile", "dumpfile", "pg_read_file", "pg_ls_dir", "lo_import", "lo_export",
		"dblink_connect", "query_to_xml", "openrowset", "opendatasource",
		"json_extract", "json_depth", "json_keys", "json_valid", "json_unquote",
		"utl_http", "utl_inaddr", "utl_file", "dbms_utility", "dbms_ldap",
		"dbms_pipe", "dbms_java", "dbms_java_test", "dbms_lock", "dbms_xmlgen",
		"information_schema", "pg_catalog", "pg_shadow", "pg_user", "pg_authid", "pg_group", "pg_roles", "pg_database",
		"wp_users", "sqlite_master", "sqlite_temp_master", "sysibm", "sysservers", "sysobjects", "syscolumns",
		"all_tables", "user_tables", "dual",
		"char", "chr", "nchar", "unhex", "from_base64", "md5", "group_concat", "concat_ws",
		"version", "database", "current_database", "current_setting", "current_user", "session_user", "system_user", "xor",
	}, true, "", nil)
	if err != nil {
		panic(err)
	}
	pingTables := mustWords("information_schema.system_users", "information_schema.system_tables")
	p, err := ragel.CompileSQLStmtPlan(ragel.SQLStmtSpec{
		MaxBytes:              16384,
		LeadKeywords:          lead,
		DisallowedVocab:       forbid,
		DisallowedMask:        ormSystemTerms,
		QuotedDisallowedMask:  ormQuotedTerms,
		BracketDisallowedMask: ormBracketTerms,
		ExprDisallowedMask:    ormExpressionTerms,
		PingTableWords:        pingTables,
		StripOuterXMLTags:     true,
		AllowEscapedPunct:     true,
	})
	if err != nil {
		panic(err)
	}
	return p
}()

const (
	wfSlotJavaDanger = iota
	wfSlotJavaBenign
	wfSlotDotNetDanger
	wfSlotDotNetBenign
	wfSlotPHPDanger
	wfSlotPHPBenign
	wfSlotPickleDanger
	wfSlotPickleBenign
	wfSlotRubyDanger
	wfSlotXMLDanger
	wfSlotXMLBenign
	wfSlotYAMLExpr
	wfSlotProtoFactory
)

var (
	httpWireKeyJavaDanger    *ragel.LiteralMask
	httpWireKeyJavaBenign    *ragel.LiteralMask
	httpWireKeyDotNetDanger  *ragel.LiteralMask
	httpWireKeyDotNetBenign  *ragel.LiteralMask
	httpWireExprMask         *ragel.LiteralMask
	httpWireProtoFactoryMask *ragel.LiteralMask
)

var httpWireFormatPlan = func() *ragel.WireFormatPlan {
	mustMask := func(terms ...string) *ragel.LiteralMask {
		bits := make([]ragel.LiteralBit, len(terms))
		for i, t := range terms {
			bits[i] = ragel.LiteralBit{Bit: i % 64, Text: t}
		}
		m, err := ragel.CompileLiteralMask(bits)
		if err != nil {
			panic(err)
		}
		return m
	}
	javaDanger := mustMask(
		"invokertransformer", "chainedtransformer", "constanttransformer", "annotationinvocationhandler",
		"badattributevalueexpexception", "templatesimpl", "jdbcrosetimpl", "jdbcrowsetimpl",
		"com.sun.rowset.", "org.apache.commons.collections", "org.apache.commons.beanutils",
		"beancomparator", "org.apache.xalan.", "javax.management.",
		"java.lang.runtime", "java.lang.processbuilder", "javax.script.scriptengine",
		"org.springframework.beans.", "org.springframework.context.", "com.mchange.v2.",
		"com.caucho.", "com.zaxxer.hikari.", "ysoserial", "bcel.util.classloader", "jndidatasourcefactory", "rmi.server.",
		"remoteobjectinvocationhandler", "dgcimpl_stub", "unicastref", "priorityqueue",
	)
	javaBenign := mustMask(
		"java.lang.string", "java.lang.integer", "java.lang.long", "java.lang.boolean",
		"java.lang.double", "java.lang.object", "java.util.arraylist", "java.util.hashmap",
		"java.util.linkedhashmap", "java.util.linkedlist", "java.util.date", "java.util.uuid",
		"java.util.locale", "java.math.bigdecimal", "java.time.", "com.example.", "org.example.",
		"org.apache.commons.pool2.", "com.acme.", "poolconfig",
	)
	dotnetDanger := mustMask(
		"objectdataprovider", "typeconfusedelegate", "windowsidentity", "activitysurrogateselector",
		"textformattingrunproperties", "expandedwrapper", "system.diagnostics.process",
		"system.web.ui.losformatter", "system.management.automation", "psobject",
		"assemblyinstaller", "xamlreader", "dataset", "datatable",
	)
	dotnetBenign := mustMask(
		"system.string", "system.int32", "system.int64", "system.boolean", "system.guid",
		"system.datetime", "system.decimal", "system.collections.generic.list",
	)
	phpDanger := mustMask(
		"__wakeup", "__destruct", "__tostring", "guzzlehttp", "monolog", "symfony",
		"laravel", "illuminate", "zend", "swift_", "phpunit", "dompdf", "tcpdf",
		"phar://", "system", "passthru", "shell_exec", "eval", "popen", "proc_open",
	)
	phpBenign := mustMask(`o:8:"stdclass":`, `o:8:"datetime":`, `o:17:"datetimeimmutable":`, `o:12:"dateinterval":`, `o:12:"datetimezone":`)
	pickleDanger := mustMask(
		"os\nsystem", "posix\nsystem", "nt\nsystem", "subprocess", "builtins\neval",
		"builtins\nexec", "__builtin__", "eval", "exec", "popen", "commands", "webbrowser",
		"\x8c\x02os", "\x8c\x05posix", "\x8c\x06system", "os\x8c\x06system", "posix\x8c\x06system",
	)
	pickleBenign := mustMask(
		"datetime\ndate", "datetime\ntime", "datetime\ndatetime", "datetime\ntimedelta",
		"decimal\ndecimal", "builtins\nset", "builtins\nfrozenset", "collections\nordereddict",
		"\x8c\x08datetime", "\x8c\x07decimal", "datetime",
	)
	rubyDanger := mustMask(
		"gem::installer", "gem::specfetcher", "gem::requirement", "activesupport::deprecation",
		"::erb", "\x03erb", "net::writeadapter", "open3",
	)
	xmlDanger := mustMask(
		"<!entity", "xi:include", "<esi:include", "xsl:stylesheet",
		"<!--#exec", "<!--#include", "<java version=", "java.beans.xmldecoder",
		"<dynamic-proxy", "class=\"java.lang.processbuilder",
		"com.alibaba.druid.pool.druiddatasource", "classpathxmlapplicationcontext", "filesystemxmlapplicationcontext",
		"jnditemplate", "org.springframework.context.support.",
	)
	xmlBenign := mustMask(
		"<groovy.util.mapentry>", "<map><entry>", "<linked-hash-map>", "<java.util.hashmap>",
	)
	// The standalone expression check needs only bit 1. Keeping these
	// terms separate also bounds its packed literal plan to 64 bytes.
	expressions := []ragel.LiteralBit{
		{Bit: 1, Text: "${jndi:"}, {Bit: 1, Text: "${java:"}, {Bit: 1, Text: "${env:"},
		{Bit: 1, Text: "${sys:"}, {Bit: 1, Text: "#{t(java."}, {Bit: 1, Text: "${t(java."},
		{Bit: 1, Text: `\u0024{`}, {Bit: 1, Text: `\x24{`},
	}
	exprOnly, err := ragel.CompileLiteralMask(expressions)
	if err != nil {
		panic(err)
	}
	yamlExpr, err := ragel.CompileLiteralMask(append([]ragel.LiteralBit{
		{Bit: 0, Text: "!!javax."}, {Bit: 0, Text: "!!java."}, {Bit: 0, Text: "!ruby/object:"},
		{Bit: 0, Text: "!!python/object"}, {Bit: 0, Text: "!!python/name:"},
		{Bit: 0, Text: "!!com.sun."}, {Bit: 0, Text: "!!org.springframework."}, {Bit: 0, Text: "!!org.apache."},
	}, expressions...))
	if err != nil {
		panic(err)
	}
	protoFactory, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
		{Bit: 0, Text: `"__proto__"`}, {Bit: 0, Text: `'__proto__'`}, {Bit: 0, Text: `.__proto__`},
		{Bit: 0, Text: `__proto__[`}, {Bit: 0, Text: `__proto__.`},
		{Bit: 0, Text: "constructor.prototype"}, {Bit: 0, Text: "prototype.pollut"}, {Bit: 0, Text: "class.module.classloader"},
		{Bit: 1, Text: "javax.naming.initialcontext"}, {Bit: 1, Text: "java.lang.runtime"},
		{Bit: 1, Text: "scriptenginemanager"}, {Bit: 1, Text: "javax.el.elprocessor"},
	})
	if err != nil {
		panic(err)
	}
	jwtKidDanger := mustMask("../", `..\`, ";", "|", "/etc/", "/proc/", "/dev/null", "' union ", `" union `)
	jwtURL := mustMask("http://", "file://", "gopher://", "127.0.0.1", "169.254.", "localhost", "oast", "attacker", "evil.", "burpcollaborator")
	jwtReinf := mustMask(`"admin"`, `"superuser"`, `"root"`, `"role":"admin"`, `"is_admin":true`, `"admin":true`)

	httpWireKeyJavaDanger = javaDanger
	httpWireKeyJavaBenign = javaBenign
	httpWireKeyDotNetDanger = dotnetDanger
	httpWireKeyDotNetBenign = dotnetBenign
	httpWireExprMask = exprOnly
	httpWireProtoFactoryMask = protoFactory

	p, err := ragel.CompileWireFormatPlan(ragel.WireFormatSpec{
		Masks: [ragel.WireFormatMaxMasks]*ragel.LiteralMask{
			wfSlotJavaDanger:   javaDanger,
			wfSlotJavaBenign:   javaBenign,
			wfSlotDotNetDanger: dotnetDanger,
			wfSlotDotNetBenign: dotnetBenign,
			wfSlotPHPDanger:    phpDanger,
			wfSlotPHPBenign:    phpBenign,
			wfSlotPickleDanger: pickleDanger,
			wfSlotPickleBenign: pickleBenign,
			wfSlotRubyDanger:   rubyDanger,
			wfSlotXMLDanger:    xmlDanger,
			wfSlotXMLBenign:    xmlBenign,
			wfSlotYAMLExpr:     yamlExpr,
			wfSlotProtoFactory: protoFactory,
		},
		MaskFormatGate: [ragel.WireFormatMaxMasks]ragel.WireFormatBits{
			wfSlotJavaDanger:   ragel.WireFmtJava | ragel.WireFmtHessian,
			wfSlotJavaBenign:   ragel.WireFmtJava | ragel.WireFmtHessian,
			wfSlotDotNetDanger: ragel.WireFmtDotNet,
			wfSlotDotNetBenign: ragel.WireFmtDotNet,
			wfSlotPHPDanger:    ragel.WireFmtPHP | ragel.WireFmtPHPArray,
			wfSlotPHPBenign:    ragel.WireFmtPHP,
			wfSlotPickleDanger: ragel.WireFmtPickle,
			wfSlotPickleBenign: ragel.WireFmtPickle,
			wfSlotRubyDanger:   ragel.WireFmtRuby,
			wfSlotXMLDanger:    ragel.WireFmtXML,
			wfSlotXMLBenign:    ragel.WireFmtXML,
			wfSlotYAMLExpr:     ragel.WireFmtYAML,
			wfSlotProtoFactory: ragel.WireFmtJava | ragel.WireFmtXML | ragel.WireFmtYAML,
		},
		JWSKeyIDMask:   jwtKidDanger,
		JWSURLMask:     jwtURL,
		JWSSampleMask:  jwtReinf,
		Reference:      destinationSyntax,
		MaxDecompBytes: 16384,
	})
	if err != nil {
		panic(err)
	}
	return p
}()

var httpReferenceViewOpts = func() ragel.ReferenceViewOptions {
	pathPfx, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
		{Bit: 0, Text: "/etc/passwd"}, {Bit: 0, Text: "/etc/shadow"}, {Bit: 0, Text: "/etc/hosts"},
		{Bit: 0, Text: "/etc/group"}, {Bit: 0, Text: "/etc/crontab"}, {Bit: 0, Text: "/proc/self/"},
		{Bit: 0, Text: "/proc/1/"}, {Bit: 0, Text: "/var/run/docker.sock"}, {Bit: 0, Text: "/run/docker.sock"},
		{Bit: 0, Text: "/var/run/secrets/kubernetes.io/"}, {Bit: 0, Text: "/android_asset/"},
		{Bit: 0, Text: "/c:/windows/"}, {Bit: 0, Text: "/windows/win.ini"}, {Bit: 0, Text: "/windows/system32/"},
		{Bit: 1, Text: "/get "}, {Bit: 1, Text: "/post "}, {Bit: 1, Text: "/put "},
		{Bit: 1, Text: "/delete "}, {Bit: 1, Text: "/info "}, {Bit: 1, Text: "/stats "},
		{Bit: 1, Text: "/config "}, {Bit: 1, Text: "/auth "}, {Bit: 1, Text: "/set "}, {Bit: 1, Text: "/eval "},
	})
	if err != nil {
		panic(err)
	}
	mgmtWords, err := ragel.CompileASCIIClassifier([]string{
		`(?i:admin|internal|private|actuator|debug|metrics|manager|_cat|_cluster|_nodes|_search|config_dump|server_info|containers|exec|pods|secrets|version|v2\.0)`,
	}, 512)
	if err != nil {
		panic(err)
	}
	rootKeys, err := ragel.CompileASCIIClassifier([]string{
		`(?i:url|uri|to|u|src|next|next_url|redirect|redirect_url|return|returnurl|return_url|return_to|goto|forward|forward_url|dest|destination|continue|redir|ret|rurl|out|go|r|target)`,
	}, 512)
	if err != nil {
		panic(err)
	}
	wrapperPfx, err := ragel.CompileASCIIClassifier([]string{
		`(?i:intent://|android-app://|itms-apps://|market://|ms-msdt:|search-ms:)`,
	}, 256)
	if err != nil {
		panic(err)
	}
	dispatchSegs, err := ragel.CompileASCIIClassifier([]string{
		`(?i:go|out|jump|redirect|redir|redirect-to|r|proxy|fetch|img|preview|login|logout|signin|forward|next|return|url|continue|open|webview|callback|301|302|307)`,
	}, 512)
	if err != nil {
		panic(err)
	}
	hostSuf, err := ragel.CompileASCIIClassifier([]string{
		`(?i:.*\.service\.consul|.*\.node\.consul|.*\.consul)`,
		`(?i:.*\.svc\.cluster\.local|.*\.svc|.*\.kube-system)`,
		`(?i:metadata\.google\.internal|metadata\.goog|instance-data|169\.254\.169\.254\.nip\.io)`,
	}, 512)
	if err != nil {
		panic(err)
	}
	return ragel.ReferenceViewOptions{
		TailExtMask:       execExtOnlyMask,
		PathPrefixMask:    pathPfx,
		PathFirstSegWords: mgmtWords,
		RootKeyWords:      rootKeys,
		WrapperPrefixes:   wrapperPfx,
		DispatchSegments:  dispatchSegs,
		HostSuffixClass:   hostSuf,
		HeaderSplitPrefix: "location:",
		Fold:              scalarFoldPlan,
		Escape:            requestHexPlan,
		Percent:           viewPctLitUTF8,
		AllowObscured:     true,
	}
}()

var httpPrivateTargetEdges = func() *ragel.EdgePlan {
	var suf []ragel.Anchor
	add := func(terms ...string) {
		for _, t := range terms {
			suf = append(suf, ragel.Anchor{Bit: 0, Text: t, FoldASCII: true, Mode: ragel.PrefixSOI})
		}
	}
	add(
		"/.env", "/.env.local", "/.env.production", "/.git-credentials", "/.htpasswd", "/.htaccess",
		"/web.config", "/id_rsa", "/id_ed25519", "/.npmrc", "/.netrc",
		"/.git/config", "/.git/head", "/.git/index", "/.git/packed-refs",
		"/.svn/entries", "/.svn/wc.db", "/web-inf/web.xml",
		".bak", ".backup", ".bkp", ".old", ".save", ".swp", ".swo", ".inc", ".cnf",
	)
	webExts := []string{
		".php", ".php3", ".php5", ".jsp", ".jspx", ".asp", ".aspx", ".cgi", ".pl", ".py", ".rb",
		".cfm", ".config", ".env", ".conf", ".ini", ".html", ".htm", ".css", ".js", ".xml", ".json",
		".gif", ".png", ".jpg", ".jpeg", ".svg",
	}
	for _, ext := range webExts {
		add(ext+"~", ext+".java")
	}
	p, err := ragel.CompileEdges(ragel.EdgeSpec{
		MinWidth: 3,
		MaxWidth: 1 << 20,
		Suffix:   suf,
	})
	if err != nil {
		panic(err)
	}
	return p
}()

// Compiled cold scalar-proof dictionary (only invoked on the <0.4% fields that
// fail sparse admission & obfuscation skip gates and reach completeArgument).
const (
	scBitXSS = iota
	scBitSQL
	scBitCMD
	scBitSSTI
	scBitPath
	scBitSSRF
	scBitXXE
	scBitDeser
	scBitUpload
	scBitWebShell
	scBitCRLF
	scBitLDAP
)

var httpScalarProofMask = func() *ragel.LiteralMask {
	var spec []ragel.LiteralBit
	add := func(bit int, terms ...string) {
		for _, t := range terms {
			spec = append(spec, ragel.LiteralBit{Bit: bit, Text: t})
		}
	}
	add(scBitXSS,
		"vbscript:", "data:text/html", "+adw-script",
		"<base href=", "<base\thref=",
		"<img name='cookie'", "<img name=\"cookie\"",
		"?callback=window.name", "callback=window.name",
	)
	add(scBitSQL,
		"union select", "union all select",
		"waitfor delay", "pg_sleep(", "benchmark(", "extractvalue(",
		"updatexml(", "into outfile", "into dumpfile",
		"load_file(", "' or '1'='1", "\" or \"1\"=\"1", "1' or 1=1",
		"'; drop ", "'; select ", "from(select",
	)
	add(scBitCMD,
		"$(id)", "`id`", ";id;", ";id\n", "|id\n", "; id", "| id", "&& pwd", "&& id",
		"$(whoami)", "`whoami`", ";whoami", "|whoami", "; whoami", "| whoami",
		"/bin/sh -", "/bin/bash -", "cmd.exe /c", "powershell -",
		"cat /etc/passwd", "wget http", "curl http", "nc -e", "bash -i",
		"$ifs", "xp_cmdshell", "rm -rf /", "getent passwd",
		"\u2029pwd", "\u2028pwd", "\nwhoami",
	)
	add(scBitSSTI,
		"{{7*7}}", "${7*7}", "#{7*7}", "<%= 7*7 %>",
		"__subclasses__", "__globals__", "__builtins__",
		`\137\137class`, `\137\137mro`, `\137\137globals`, `\137\137builtins`, `\137\137subclasses`,
		`\\137\\137class`, `\\137\\137mro`, `\\137\\137globals`, `\\137\\137builtins`,
		`\x5f\x5fclass`, `\x5f\x5fmro`, `\x5f\x5fglobals`, `\x5f\x5fbuiltins`,
		`\\x5f\\x5fclass`, `\\x5f\\x5fmro`, `\\x5f\\x5fglobals`, `\\x5f\\x5fbuiltins`,
		"${jndi:", "#{t(java.", "${t(java.", "@ognl.",
		"freemarker.template.utility", "<#assign",
	)
	add(scBitPath,
		"php://filter", "php://input", "file:///etc/",
	)
	add(scBitSSRF,
		"http://169.254.169.254", "gopher://127.0.0.1", "dict://127.0.0.1",
		"http://metadata.google.internal", "http://100.100.100.200",
	)
	add(scBitXXE, "<!entity", "system \"file://", "system 'file://", "xi:include")
	add(scBitDeser, "objectdataprovider", "invokertransformer", "ysoserial", "__halt_compiler()")
	add(scBitUpload,
		"php_admin_value", "addtype application/x-httpd-php",
		"allow_url_include=on",
		"options +includes", "errordocument 404 /uploads/", "setenvif user-agent",
		"scriptprocessor=", "validaterequest=\"false\"", "::$data", ".php%00.",
	)
	add(scBitWebShell,
		"eval($_", "system($_", "passthru($_", "shell_exec($_", "<%@ page",
		"runtime.getruntime().exec", "<% eval ", "<%eval ", "<%@ webhandler",
		"vm.runinnewcontext", "groovyshell", "loadstring(", "kernel.send(",
		"require('child_process')", "require(\"child_process\")", "eval(compile(",
		"@{ var ", "system.io.file.readalltext", "'sys'.'tem'", "chr(115).chr(121)",
	)
	add(scBitCRLF, "\r\nset-cookie:", "\r\nlocation:", "\r\nx-injected:", "\u2028set-cookie:", "\u2029set-cookie:")
	add(scBitLDAP, ")(|(uid=*", ")(|(cn=*", "*)(uid=*))(|(uid=*", ")(&(objectclass=*", "1.2.840.113556",
		`eval "return `, `eval 'return `, "redis.call(", "evalsha ", "script load ", "'; return ", "' || '1'=='1", "' || 1==1",
	)
	m, err := ragel.CompileLiteralMask(spec)
	if err != nil {
		panic(err)
	}
	return m
}()

var httpScalarPeeledMask = func() *ragel.LiteralMask {
	var spec []ragel.LiteralBit
	add := func(bit int, terms ...string) {
		for _, t := range terms {
			spec = append(spec, ragel.LiteralBit{Bit: bit, Text: t})
		}
	}
	add(scBitXSS,
		"<script", "</script",
		"onerror=", "onload=", "onfocus=", "onmouseover=",
		"document.cookie", "alert(", "prompt(", "confirm(",
	)
	add(scBitSQL, "select * from", "select 1 from", "sleep(", "information_schema", " or 1=1", "declare @")
	add(scBitCMD, "whoami", "/bin/sh", "/bin/bash", "cmd.exe", "powershell", "id;", "ls -la", "uname -a", "quit\r\n", "rcpt to:")
	add(scBitSSTI, "{{config", "__class__", "#context")
	add(scBitSSRF, "http://127.0.0.1", "http://localhost", "http://[::1]")
	add(scBitWebShell, "<?php")
	add(scBitLDAP, "$where", "db.", "(uid=", "1.2.840.113556", ":2.5.13.")
	m, err := ragel.CompileLiteralMask(spec)
	if err != nil {
		panic(err)
	}
	return m
}()

func scalarMaskToBehavior(lo uint64) HTTPBehavior {
	switch {
	case lo&(1<<scBitWebShell) != 0:
		return HTTPBehaviorServerScript
	case lo&(1<<scBitDeser) != 0:
		return HTTPBehaviorDeserialization
	case lo&(1<<scBitXXE) != 0:
		return HTTPBehaviorExternalEntity
	case lo&(1<<scBitCMD) != 0:
		return HTTPBehaviorCommand
	case lo&(1<<scBitSQL) != 0:
		return HTTPBehaviorSQL
	case lo&(1<<scBitXSS) != 0:
		return HTTPBehaviorActiveMarkup
	case lo&(1<<scBitSSTI) != 0:
		return HTTPBehaviorTemplateProbe
	case lo&(1<<scBitSSRF) != 0:
		return HTTPBehaviorSSRF
	case lo&(1<<scBitPath) != 0:
		return HTTPBehaviorSystemPath
	case lo&(1<<scBitUpload) != 0:
		return HTTPBehaviorFileUpload
	case lo&(1<<scBitCRLF) != 0:
		return HTTPBehaviorHeaderBoundary
	case lo&(1<<scBitLDAP) != 0:
		return HTTPBehaviorQueryOperator
	}
	return 0
}

func resolveClosedWitnessOutput(w *HTTPRegionWorkspace, index int, out ragel.RegionOutput, acts ragel.ActionFacts, flags *payloadFlagIDs, wWit *segmentWitness) bool {
	cm, ok, _, avail := w.cachedEvalClassicalOutput(index, out, acts, ragel.TrackRaw, flags, 0, true)
	if !avail {
		return false
	}
	if !ok && cm.serialized == 0 {
		wWit.ready, wWit.decodedReady = true, true
	}
	return true
}

func resolveRankWitnessOutput(w *HTTPRegionWorkspace, index int, out ragel.RegionOutput, acts ragel.ActionFacts, nf ragel.NarrowingFacts, flags *payloadFlagIDs, wWit *segmentWitness, needDecView, needGhost, needRawCls, needDecCls bool) bool {
	*wWit = segmentWitness{}
	if needGhost {
		wWit.ghost, wWit.ghostOK = evaluateGhostNarrowing(nf, false, true)
	}
	if needRawCls {
		cm, ok, _, avail := w.cachedEvalClassicalOutput(index, out, acts, ragel.TrackRaw, flags, 0, true)
		if !avail {
			return false
		}
		wWit.raw, wWit.rawOK = cm, ok
	}
	wWit.decodedReady = !needDecView
	if needDecView && !wWit.rawOK {
		if needDecCls {
			cmDec, okDec, _, availDec := w.cachedEvalClassicalOutput(index, out, acts, ragel.TrackDecoded, flags, 0, true)
			if !availDec {
				return false
			}
			wWit.decoded, wWit.decodedOK = cmDec, okDec
		}
		wWit.decodedReady = true
	}
	return true
}

func resolveRankDocumentScores(out ragel.RegionOutput, acts ragel.ActionFacts, regs *payloadRegIDs, subs *payloadSubIDs, decView, freqZeroClean bool, width, normLen, urlEncBytes int, allowCfg, cleanSystemd bool) documentScores {
	var regexScore, logScore float32
	if freqZeroClean && width >= 4 {
		regexScore = float32(lazySubReg(out, acts, ragel.TrackRaw, subs.regexDef, regs.regexRuleScore)) * 0.01
	}
	if regexScore == 0 && decView && urlEncBytes >= 3 && normLen >= 4 {
		regexScore = float32(lazySubReg(out, acts, ragel.TrackDecoded, subs.regexDef, regs.regexRuleScore)) * 0.01
	}
	if regexScore < .8 && allowCfg {
		if cleanSystemd {
			logScore = .94
		} else {
			if freqZeroClean && width >= 24 {
				logScore = float32(lazySubReg(out, acts, ragel.TrackRaw, subs.configLog, regs.cfgLogScore)) * 0.01
			}
			if logScore == 0 && decView && urlEncBytes >= 3 && normLen >= 24 {
				logScore = float32(lazySubReg(out, acts, ragel.TrackDecoded, subs.configLog, regs.cfgLogScore)) * 0.01
			}
		}
	}
	return documentScores{regex: regexScore, log: logScore}
}

// isChainEnclosedInInlineDoc uses ragel.ActionFacts.ChainEnclosure/ChainRawEnclosure
// already computed by Minirehs enclosure.go, eliminating redundant byte rescans.
func isChainEnclosedInInlineDoc(acts ragel.ActionFacts, cid ragel.ChainID, hasDec, decodedFenced bool) bool {
	checkEncl := func(e uint16, cell uint64) bool {
		if ragel.Class(cell)&(textCommand|textBinary|textScheme) != 0 {
			return false
		}
		if e&(ragel.EnclOpenBacktick|ragel.EnclCloseBacktick) == (ragel.EnclOpenBacktick | ragel.EnclCloseBacktick) {
			return true
		}
		if e&ragel.EnclPipeRow != 0 {
			return true
		}
		if e&(ragel.EnclOpenBracket|ragel.EnclCloseLink) == (ragel.EnclOpenBracket|ragel.EnclCloseLink) && e&ragel.EnclLinkUnsafe == 0 {
			return true
		}
		return false
	}
	if !decodedFenced && acts.Chain(ragel.TrackRaw, cid).Unfenced > 0 {
		_, last := acts.ChainEnclosure(ragel.TrackRaw, cid)
		if checkEncl(last, acts.ChainCellClasses(ragel.TrackRaw, cid)) {
			return true
		}
	}
	if hasDec && acts.Chain(ragel.TrackDecoded, cid).Unfenced > 0 {
		if decodedFenced {
			_, last := acts.ChainEnclosure(ragel.TrackDecoded, cid)
			if checkEncl(last, acts.ChainCellClasses(ragel.TrackDecoded, cid)) {
				return true
			}
		} else {
			rawE := acts.ChainRawEnclosure(ragel.TrackDecoded, cid)
			if checkEncl(rawE, acts.ChainRawCellClasses(ragel.TrackDecoded, cid)) {
				return true
			}
		}
	}
	return false
}

func outIsCleanEmail(out ragel.RegionOutput, tr ragel.TrackKind, vm *[4]uint64) bool {
	const emailAllowed0 = (uint64(0x3ff) << '0') | (1 << '+') | (1 << '-') | (1 << '.')
	const emailAllowed1 = (uint64(1) << ('@' - 64)) | (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
	if (vm[0]&^emailAllowed0) != 0 || (vm[1]&^emailAllowed1) != 0 || (vm[2]|vm[3]) != 0 {
		return false
	}
	vk := ragel.ViewRaw
	if tr == ragel.TrackDecoded {
		vk = ragel.ViewDecoded
	}
	cls, ok := out.RescanViews().ClassifyView(ragel.ViewSpec{Kind: vk}, addressForms)
	return ok && cls == 1
}

func outIsCleanClientHintBrandList(out ragel.RegionOutput, tr ragel.TrackKind) bool {
	vk := ragel.ViewRaw
	if tr == ragel.TrackDecoded {
		vk = ragel.ViewDecoded
	}
	tf, ok := clientBrandList.EvalOn(out, ragel.ViewSpec{Kind: vk}, nil, nil, nil)
	return ok && tf.Status == 0 && tf.Forms != 0 && tf.Classes&(textPrototype|textRepeated) == 0
}

func outIsCleanHeaderRole(out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, role ragel.FieldRole, slot uint8) (cleanHdr, cleanETag, chShort bool) {
	if st == nil || st.BytesTotal == 0 || st.BytesTotal > 512 || (st.RawByteMask[2]|st.RawByteMask[3]) != 0 ||
		(st.RawByteMask[0]&0xffffffff) != 0 || (st.RawByteMask[1]>>63) != 0 {
		return false, false, false
	}
	if st.RawTrim.LeadWS != 0 || st.RawTrim.TrailWS != 0 {
		return false, false, false
	}
	rm := &st.RawByteMask
	lex := outLexBits(out, ragel.TrackRaw)
	anc := outAnchorBits(acts, ragel.TrackRaw)
	switch role {
	case roleHeaderUA:
		if st.RawTrim.FirstByte == 'M' && st.BytesTotal >= 12 {
			cls, ok := out.RescanViews().ClassifyView(ragel.ViewSpec{Kind: ragel.ViewRaw}, productForms)
			return ok && cls == 1, false, false
		}
		return false, false, false
	case roleHeaderAccept, roleHeaderAcceptLang:
		if st.BytesTotal < 3 || st.BytesTotal > 384 || st.RawTrim.FirstByte == '/' || st.RawTrim.LastByte == '.' {
			return false, false, false
		}
		if (rm[0]&nonCleanAcceptMask0)|(rm[1]&nonCleanAcceptMask1) != 0 {
			return false, false, false
		}
		if lex&(1<<lexDotDot|1<<lexSpaceDot|1<<lexSemiDot) != 0 || anc&(ancDOSReserved|ancHTTPMethodSpace) != 0 {
			return false, false, false
		}
		if maskHas(rm, '.') && outTailEdgeBits(out, ragel.TrackRaw)&tailEdgeExec != 0 {
			return false, false, false
		}
		return true, false, false
	case roleHeaderETag:
		if st.BytesTotal >= 4 && st.BytesTotal <= 96 && st.RawTrim.LastByte == '"' {
			const etagBad0 = ^uint64((uint64(0x3ff) << '0') | (1 << '-') | (1 << '"') | (1 << '/'))
			const etagBad1 = ^uint64((uint64(0x3f) << ('A' - 64)) | (uint64(0x3f) << ('a' - 64)) | (1 << ('_' - 64)) | (1 << ('W' - 64)))
			if (rm[0]&etagBad0)|(rm[1]&etagBad1) == 0 && (st.RawTrim.FirstByte == '"' || st.RawTrim.FirstByte == 'W') {
				return true, true, false
			}
		}
		return false, false, false
	case roleHeaderClientHint:
		if st.BytesTotal == 2 && anc&ancClientHintShort != 0 {
			return true, false, true
		}
		if st.RawTrim.FirstByte == '"' && st.RawTrim.LastByte == '"' {
			cls, ok := out.RescanViews().ClassifyView(ragel.ViewSpec{Kind: ragel.ViewRaw}, hintForms)
			return ok && cls == 1, false, false
		}
		return false, false, false
	case roleHeaderStdFetch:
		return anc&ancFetchOrPriorityHdr != 0, false, false
	case roleHeaderStd:
		if st.RawTrim.LastByte == '.' {
			return false, false, false
		}
		switch slot {
		case hdrSlotStdPlain:
			if anc&ancCleanContentType != 0 {
				return true, false, false
			}
			if (rm[0]&nonCleanAcceptMask0)|(rm[1]&nonCleanAcceptMask1) != 0 || st.RawTrim.FirstByte == '/' {
				return false, false, false
			}
			if lex&(1<<lexDotDot|1<<lexSpaceDot|1<<lexSemiDot) != 0 || anc&(ancDOSReserved|ancHTTPMethodSpace) != 0 {
				return false, false, false
			}
			if maskHas(rm, '.') && outTailEdgeBits(out, ragel.TrackRaw)&tailEdgeExec != 0 {
				return false, false, false
			}
			return st.BytesTotal >= 2 && st.BytesTotal <= 256, false, false
		case hdrSlotStdHost:
			if !isStrictCleanHeaderExactSlot(hdrSlotStdHost, st) {
				return false, false, false
			}
			if maskHas(rm, '.') && (lex&(1<<lexDotDot) != 0 || outTailEdgeBits(out, ragel.TrackRaw)&tailEdgeExec != 0) {
				return false, false, false
			}
			return true, false, false
		case hdrSlotStdIPList:
			if !isStrictCleanHeaderExactSlot(hdrSlotStdIPList, st) {
				return false, false, false
			}
			return lex&(1<<lexDotDot) == 0, false, false
		case hdrSlotStdDate:
			return isStrictCleanHeaderExactSlot(hdrSlotStdDate, st), false, false
		}
	}
	return false, false, false
}

func outRecordForm(out ragel.RegionOutput, m *httpFieldMeta, decoded, cookie bool, required byte) bool {
	slot := &m.rawRecord
	vk := ragel.ViewRaw
	if decoded {
		slot = &m.normRecord
		vk = ragel.ViewDecoded
	}
	if *slot == 0 {
		if st := out.BorrowStats(); st != nil {
			if !possibleRecordForm(st, decoded) {
				*slot = checkedRecordRoles
				if cookie {
					required <<= 4
				}
				return *slot&required != 0
			}
		}
		rf, ok := fieldRecordPlans[1].EvalOn(out, ragel.ViewSpec{Kind: vk}, &ragel.RecordSpanRule{
			TriggerMask:     [4]uint64{1<<'.' | 1<<'/' | 1<<':', 1 << ('\\' - 64)},
			RejectTerminals: execExtOnlyMask,
			RejectMask:      fieldLexMask,
		})
		roles := checkedRecordRoles
		if ok && rf.Checked && !rf.SuspiciousSpan && rf.AcceptedProfiles != 0 {
			form := recordAny
			if !rf.HasRootScalar {
				form |= recordObjectList
				if !rf.RootArray && out.Width() >= 7 {
					form |= recordObject
				}
			}
			if rf.AcceptedProfiles&1 != 0 {
				roles |= form
			}
			if rf.AcceptedProfiles&2 != 0 {
				roles |= form << 4
			}
		}
		*slot = roles
	}
	if cookie {
		required <<= 4
	}
	return *slot&required != 0
}

func outCookieAssignments(out ragel.RegionOutput, tr ragel.TrackKind, checkLabels bool, unwrapQuotes bool) ragel.FormViewFacts {
	vk := ragel.ViewRaw
	if tr == ragel.TrackDecoded {
		vk = ragel.ViewDecoded
	}
	var wp *ragel.WordPlan
	if eng := globalRulesEng; eng != nil {
		wp = eng.identifierWords
	}
	f, _ := cookieAssignmentPlan.EvalOn(out, ragel.ViewSpec{Kind: vk}, ragel.FormViewOptions{
		MaxDistinct:  48,
		NonLabelTags: assignmentNonLabel,
		BadKeyClass:  assignmentVerb | assignmentLength,
		SpaceTag:     assignmentSpace,
		EqualTag:     1 << hppEq,
		LabelWords:   wp,
		PublicRef:    destinationSyntax,
		PublicMask:   referenceWeb,
		CheckLabels:  checkLabels,
		UnwrapQuotes: unwrapQuotes,
	})
	return f
}

func outHasUploadFilename(out ragel.RegionOutput, tr ragel.TrackKind, m *[4]uint64) bool {
	if !maskHas(m, '.') {
		return false
	}
	return outTailEdgeBits(out, tr)&tailEdgeExec != 0
}

var httpResPathPrefixClass = func() *ragel.ASCIIClassifier {
	c, err := ragel.CompileASCIIClassifier([]string{
		`(?i:/tmp/sess_|(?:/var)?/run/docker\.sock|/var/run/secrets/kubernetes\.io/serviceaccount/|/proc/(?:self|[0-9]+)/|\\etc\\(?:passwd|shadow)|c:\\windows\\)`,
		`(?i:(?:php|phar|expect|zip|compress\.zlib|bzip2|ogg|rar|ftp|ftps)://|jar:|file:///(?:etc/(?:passwd|shadow|hosts)|proc/self/|var/run/docker\.sock|c:/windows/))`,
	}, 1024)
	if err != nil {
		panic(err)
	}
	return c
}()

var httpWebConfigMask = func() *ragel.LiteralMask {
	var spec []ragel.LiteralBit
	add := func(bit int, terms ...string) {
		for _, t := range terms {
			spec = append(spec, ragel.LiteralBit{Bit: bit, Text: t})
		}
	}
	// Bit 0: web.config container
	add(0, "<configuration>", "web.config")
	// Bit 1: web.config section
	add(1, "<system.webserver", "<system.web>", "<connectionstrings>", "<httphandlers", "<handlers")
	// Bit 2: dangerous IIS handler/module/validation/rewrite/credential directives
	add(2,
		"scriptprocessor=", "isapimodule", "handlerfactory", "simplehandler", "pagehandlerfactory",
		"accesspolicy=", `debug="true"`, `validaterequest="false"`,
		`path="*.jpg"`, `path="*.png"`, `path="*.gif"`, `path="*.txt"`, `path="*"`,
		"<modules>", "response_server", `type="rewrite"`, "connectionstring=",
	)
	m, err := ragel.CompileLiteralMask(spec)
	if err != nil {
		panic(err)
	}
	return m
}()

var httpUploadExcerptMask = func() *ragel.LiteralMask {
	var spec []ragel.LiteralBit
	add := func(bit int, terms ...string) {
		for _, t := range terms {
			spec = append(spec, ragel.LiteralBit{Bit: bit, Text: t})
		}
	}
	// Bit 0: multipart / upload part envelope markers
	add(0, "content-disposition:", "filename*=", "filename*0", "boundary=")
	// Bit 1: filename= marker
	add(1, "filename=", "filename:")
	// Bit 2: dangerous script/exec filename extensions or traversal inside upload excerpt
	add(2,
		".php", ".phtml", ".php3", ".php5", ".php7", ".phar", ".pht",
		".jsp", ".jspx", ".jspf", ".asp", ".aspx", ".ashx", ".asmx", ".asax",
		".cgi", ".pl", ".sh", ".cfm", ".cfc", ".war", ".htaccess", ".user.ini", "web.config",
		"../", `..\`, "%2e%2e/", "/etc/",
	)
	// Bit 3: executable MIME types or framing conflict markers
	add(3,
		"application/x-httpd-php", "x-httpd-php", "application/x-php", "application/x-sh",
		"application/x-shellscript", "application/x-executable", "application/x-msdownload",
		"transfer-encoding: chunked", ":\r\n filename", ";\r\n filename", ";\n filename", ";\r\n\tfilename",
	)
	// Bit 4: WebDAV / upload directory override
	add(4, "mkcol /", "move /", "copy /", "proppatch /", "x-upload-path:", "x-target-path:", "x-file-name:", `"upload_dir"`, `"target_dir"`)
	m, err := ragel.CompileLiteralMask(spec)
	if err != nil {
		panic(err)
	}
	return m
}()

func outEvalWebConfigOrUploadExcerpt(out ragel.RegionOutput, vs ragel.ViewSpec, mask *[4]uint64) HTTPBehavior {
	if mask == nil || (maskHas(mask, '<') && maskLetter(mask, 'c') && maskLetter(mask, 'e')) {
		if m, ok := out.RescanViews().MatchViewMask(vs, httpWebConfigMask); ok && m[0]&(1<<0) != 0 && m[0]&(1<<1) != 0 && m[0]&(1<<2) != 0 {
			return HTTPBehaviorFileUpload
		}
	}
	if mask == nil || ((maskHas(mask, '=') || maskHas(mask, ':') || maskHas(mask, '/')) && (maskHas(mask, '.') || maskHas(mask, '/') || maskHas(mask, '\n')) && (maskLetter(mask, 'f') || maskLetter(mask, 'd') || maskLetter(mask, 'b') || maskLetter(mask, 'p') || maskLetter(mask, 'x') || maskLetter(mask, 'm') || maskLetter(mask, 'c'))) {
		if m, ok := out.RescanViews().MatchViewMask(vs, httpUploadExcerptMask); ok && ((m[0]&(1<<0|1<<1) != 0 && m[0]&(1<<2|1<<3) != 0) || (m[0]&(1<<4) != 0 && m[0]&(1<<2) != 0)) {
			return HTTPBehaviorFileUpload
		}
	}
	return 0
}

func outHasResourcePath(out ragel.RegionOutput, tr ragel.TrackKind, m *[4]uint64, passiveKey bool) bool {
	const resDisallowed0 = (uint64(1) << 33) - 1 | 1<<'"' | 1<<'\'' | 1<<'<' | 1<<'>'
	const resDisallowed1 = 1<<(0x60&63) | 1<<(127&63)
	if passiveKey || out.Width() > 576 ||
		(m[0]&resDisallowed0) != 0 || (m[1]&resDisallowed1) != 0 ||
		(m[0]&(1<<'/'|1<<':') == 0 && m[1]&(1<<('\\'-64)) == 0 && out.Width() > 4) {
		return false
	}
	if out.Width() <= 4 {
		return outAnchorBits(out.Actions(), tr)&ancDOSReserved != 0
	}
	if !possibleResourcePathPrefix(out, tr, m) {
		return false
	}
	vk := ragel.ViewRaw
	if tr == ragel.TrackDecoded {
		vk = ragel.ViewDecoded
	}
	bits, _, _, ok := out.RescanViews().PrefixView(ragel.ViewSpec{Kind: vk, MaxBytes: 576}, httpResPathPrefixClass)
	return ok && bits != 0
}

func outHasScalarProduct(out ragel.RegionOutput, tr ragel.TrackKind, genericOnly bool) bool {
	vk := ragel.ViewRaw
	if tr == ragel.TrackDecoded {
		vk = ragel.ViewDecoded
	}
	bits, end, next, ok := out.RescanViews().PrefixView(ragel.ViewSpec{Kind: vk}, scalarHeads)
	if !ok {
		return false
	}
	if bits&scalarSlash != 0 && (end == out.Meta().Length(tr) || next == '*' || next == '/') {
		bits &^= scalarSlash
	}
	if genericOnly {
		return bits&scalarIsProduct != 0 && bits&scalarArchive == 0
	}
	return bits&scalarIsProduct != 0
}

func outSelectionSyntax(out ragel.RegionOutput, tr ragel.TrackKind) uint8 {
	vk := ragel.ViewRaw
	if tr == ragel.TrackDecoded {
		vk = ragel.ViewDecoded
	}
	// This consumer reads only the whole-view forms, without word vetoes
	// or bracket counters. The diagnostic selection reader still uses both.
	forms, _ := out.RescanViews().ClassifyView(ragel.ViewSpec{Kind: vk}, selectionForms)
	return uint8(forms & 0x7)
}

func outDisplayField(out ragel.RegionOutput, tr ragel.TrackKind, m *[4]uint64, passiveKey bool) bool {
	const allowed0 = (uint64(0x3ff) << '0') | (1 << ' ') | (1 << ',') | (1 << '-') | (1 << '.') | (1 << ':') | (1 << '/')
	const allowed1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
	if (m[0]&^allowed0) != 0 || (m[1]&^allowed1) != 0 || (m[2]|m[3]) != 0 {
		return false
	}
	if maskHas(m, '.') && outHasDottedUploadCand(out, tr, m) ||
		(maskHas(m, '/') || maskHas(m, ':')) && outHasResourcePath(out, tr, m, passiveKey) {
		return false
	}
	lex, known := out.Literals(tr).Mask(fieldLexMask)
	if lex[0]&(1<<lexDotDot|1<<lexDoubleDash) != 0 || maskHas(m, ':') && lex[0]&(1<<lexHeaderSpoof) != 0 {
		return false
	}
	if known && displayWordsExcluded(out, tr, m) {
		return true
	}
	vk := ragel.ViewRaw
	if tr == ragel.TrackDecoded {
		vk = ragel.ViewDecoded
	}
	tf, ok := displayText.EvalOn(out, ragel.ViewSpec{Kind: vk}, nil, nil, nil)
	if !ok || tf.Status != 0 || tf.Classes&(textRepeated|textBinary|textScheme) != 0 ||
		tf.Bytes >= 4 && tf.Classes&textEnvelope != 0 || tf.Bytes >= 6 && tf.Classes&textCommand != 0 ||
		maskHas(m, '.') && tf.Classes&textKeyPart != 0 {
		return false
	}
	return true
}

var httpCaptionClassifier = func() *ragel.ASCIIClassifier {
	// Han script runs are folded to 'H' and CJK punctuation (：。！？) to ':' / '.'
	// inside Minirehs ClassifyFoldedScript before matching this pure ASCII DFA.
	c, err := ragel.CompileASCIIClassifier([]string{
		`(?i:H{2,8}:?[ \t]+(?:\([a-z][+*/-][a-z]\)=[a-z]|\([a-z]=[0-9]+\)(?:[ \t]+(?:and|or)[ \t]+\([a-z]=[0-9]+\))+))`,
		`(?i:H{2,10}:[ \t]*(?:[0-9]+[ \t]+(?:and|or|xor)[ \t]+[0-9]+[ \t]*(?:=|!=|<>|[<>]=?)[ \t]*[0-9]+[ \t]+H{2,24}|select[ \t]+(?:\*|[a-z_][a-z0-9_]*)[ \t]+from[ \t]+[a-z_][a-z0-9_]*[ \t]+(?:H{2,8}[ \t]*[0-9]+(?:ms|s)|where[ \t]+[a-z_][a-z0-9_]*[ \t]*=[ \t]*[0-9]+))\.?)`,
		`(?i:H{2,12}[ \t]+javascript:[ \t]+H{2,24}|(?:html[ \t]+)?H{2,12}:[ \t]*&lt;/?script&gt;|[a-zH]{2,12}:[ \t]*[a-z0-9_]*<script>[ \t]+H{2,24})`,
	}, 1024)
	if err != nil {
		panic(err)
	}
	return c
}()

var httpBoomerangKVPlan = ragel.CompileKVSchemaPlan(ragel.KVSchemaSpec{
	MinRawBytes:  12,
	MaxRawBytes:  512,
	RawPrefix:    "&quot;",
	RawSuffix:    "&quot;",
	RawSep:       "&amp;",
	DecodedOpen:  '"',
	DecodedClose: '"',
	DecodedSep:   '&',
	AssignByte:   '=',
	Fields: []ragel.KVFieldRule{
		{Key: "z", Kind: ragel.KVFieldExact, Exact: "1", Required: true, MustBeFirst: true},
		{Key: "dm", Kind: ragel.KVFieldHashDNS, Required: true},
		{Key: "si", Kind: ragel.KVFieldHexUUID, MinLen: 16, MaxLen: 64, Required: true},
		{Key: "bcn", Kind: ragel.KVFieldRootBeaconDNS, Required: true},
		{Key: "ss", Kind: ragel.KVFieldBase36Range, MinLen: 1, MaxLen: 13, Required: true},
		{Key: "sl", Kind: ragel.KVFieldBase36Range, MinLen: 1, MaxLen: 13, Required: true},
		{Key: "tt", Kind: ragel.KVFieldBase36Range, MinLen: 1, MaxLen: 13, Required: true},
		{Key: "obo", Kind: ragel.KVFieldBase36Range, MinLen: 1, MaxLen: 13},
		{Key: "ld", Kind: ragel.KVFieldBase36Range, MinLen: 1, MaxLen: 13},
		{Key: "nu", Kind: ragel.KVFieldBase36Range, MinLen: 1, MaxLen: 13},
		{Key: "cl", Kind: ragel.KVFieldBase36Range, MinLen: 1, MaxLen: 13},
		{Key: "rl", Kind: ragel.KVFieldBase36Range, MinLen: 1, MaxLen: 13},
		{Key: "r", Kind: ragel.KVFieldBase36Range, MinLen: 1, MaxLen: 13},
		{Key: "hd", Kind: ragel.KVFieldBase36Range, MinLen: 1, MaxLen: 13},
		{Key: "ul", Kind: ragel.KVFieldBase36Range, MinLen: 1, MaxLen: 13},
	},
})

var httpProseURLPlan = func() *ragel.QueryURLSchemaPlan {
	routes, err := ragel.CompileASCIIClassifier([]string{`(?i:search|s)`}, 128)
	if err != nil {
		panic(err)
	}
	keys, err := ragel.CompileASCIIClassifier([]string{`(?i:q|wd|query)`}, 128)
	if err != nil {
		panic(err)
	}
	reject, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
		{Bit: 0, Text: "--"}, {Bit: 0, Text: "<script"}, {Bit: 0, Text: "javascript:"}, {Bit: 0, Text: "../"},
	})
	if err != nil {
		panic(err)
	}
	return ragel.CompileQueryURLSchemaPlan(ragel.QueryURLSchemaSpec{
		MinBytes:       28,
		MaxBytes:       1024,
		RouteWords:     routes,
		ParamKeys:      keys,
		RejectLiterals: reject,
		MinHighBytes:   6,
		LeadPrefix:     "javascript: ",
		MinLeadWords:   3,
		MinProseBytes:  48,
		MinProseSpaces: 9,
	})
}()

var httpChatEnclosurePlan = ragel.CompileLineEnclosurePlan(ragel.LineEnclosureSpec{
	Tokens:       chatFormatDelimiterLiterals[:],
	RejectMask:   promptTerms,
	InlineDelim:  '`',
	TablePrefix:  '|',
	CommentStart: "//",
})

var httpInertCookieRejectMask = func() *ragel.LiteralMask {
	m, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
		{Bit: 0, Text: "%253b"}, {Bit: 0, Text: "%22"}, {Bit: 0, Text: "%00"},
	})
	if err != nil {
		panic(err)
	}
	return m
}()

func outPlainSearchOrProseSQL(out ragel.RegionOutput, tr ragel.TrackKind) bool {
	return httpProseURLPlan.EvalOn(out, tr)
}

func locateOperandOutput(e *payloadRulesEngine, out ragel.RegionOutput, s *ragel.StreamStats, acts ragel.ActionFacts, active uint64) labelPlacement {
	if active != operandHints && active != operandHints|timerHints {
		return noPlacement
	}
	f, ids := &e.flags, &e.ids
	if s == nil || s.BytesTotal != out.Width() || !s.ValidUTF8 || s.HasFences || s.Ctrls != 0 || s.NullBytes != 0 ||
		s.B64Len != 0 || s.NestedLayers > 1 || s.CommentHits != 0 || s.HexUniEsc != 0 ||
		s.HTMLEntCount != 0 || s.EvasionUnicodeHits != 0 ||
		acts.AnyFlag(f.hardCmdUnix) || acts.AnyFlag(f.hardCmdWin) || acts.AnyFlag(f.hardUnixShellTok) ||
		acts.AnyFlag(f.pipeCommand) || acts.AnyFlag(f.shellDelay) || acts.AnyFlag(f.trailingBareShellCmd) ||
		acts.AnyFlag(f.hardSQLCore) || acts.AnyFlag(f.hardSQLConfirm) || acts.AnyFlag(f.hardXSS) ||
		acts.AnyFlag(f.highRiskFile) || acts.AnyFlag(f.maskedSystemPath) || acts.AnyFlag(f.tmplDelims) ||
		acts.AnyFlag(f.oastCanaryHost) || acts.AnyFlag(f.computedOutput) || acts.AnyFlag(f.highRiskSSRF) ||
		acts.AnyFlag(f.commandAction) {
		return noPlacement
	}
	tr := ragel.TrackRaw
	mask := s.RawByteMask
	if s.HasDecoded {
		if !s.NormValidUTF8 || s.NormLen == 0 || s.URLEncBytes != int(s.Freq['%'])*3 {
			return noPlacement
		}
		tr = ragel.TrackDecoded
		mask = s.NormByteMask
	}
	if mask[0]&0xffffffff != 0 || mask[1]>>63 != 0 {
		return noPlacement
	}
	timer := active&timerHints != 0
	if timer && (!acts.Flag(tr, f.sqlBoolOrSelectSpace) || acts.AnyFlag(f.doubleDash)) {
		return noPlacement
	}
	off := 0
	if timer {
		off = 1
	}
	res := (ragel.SpanRelationQuery{
		Kind:   ragel.SpanRelOperandPlacement,
		ChainA: ids.cmdShellExec,
		ChainB: ids.sqlTimeBlind,
		Offset: off,
	}).EvalOn(out, tr)
	if !res.Matched {
		return noPlacement
	}
	return labelPlacement(res.End)
}

func outIsBenignSQLDoc(out ragel.RegionOutput, tr ragel.TrackKind, jsonView bool) bool {
	vs := ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: 16384}
	if jsonView {
		vs = ragel.ViewSpec{Kind: ragel.ViewJSON, JSONStrict: true, MaxBytes: 16384}
	} else if tr == ragel.TrackDecoded {
		vs = ragel.ViewSpec{Kind: ragel.ViewDecoded, MaxBytes: 16384}
	}
	sf, ok := httpSQLDocPlan.EvalOn(out, vs)
	return ok && sf.ValidSingleStmt && !sf.HasSemicolon && !sf.HasComment && !sf.HasConstComp && !sf.DisallowedHit
}

func outCommentSQLPath(out ragel.RegionOutput, tr ragel.TrackKind) bool {
	vk := ragel.ViewRaw
	if tr == ragel.TrackDecoded {
		vk = ragel.ViewDecoded
	}
	cls, ok := out.RescanViews().ClassifyView(ragel.ViewSpec{Kind: vk}, commentSQLPathClassifier)
	return ok && cls == 1
}

// fnv1a64LowerHost computes lowercase FNV-1a 64-bit hashes for host and
// registrable domain matching ragel.EvalReferenceView.
func fnv1a64LowerHost(host []byte) (hostHash, domainHash uint64) {
	if len(host) == 0 {
		return 0, 0
	}
	// Strip optional :port or [ipv6]:port
	h := host
	if h[0] == '[' {
		if end := findByte(h, ']'); end > 0 {
			h = h[1:end]
		}
	} else if col := findLastByte(h, ':'); col > 0 && findByte(h[:col], ':') < 0 {
		h = h[:col]
	}
	for len(h) > 0 && h[len(h)-1] == '.' {
		h = h[:len(h)-1]
	}
	if len(h) == 0 {
		return 0, 0
	}
	hashLower := func(b []byte) uint64 {
		var x uint64 = 14695981039346656037
		for _, c := range b {
			if c >= 'A' && c <= 'Z' {
				c += 32
			}
			x ^= uint64(c)
			x *= 1099511628211
		}
		return x
	}
	hostHash = hashLower(h)
	lastDot := findLastByte(h, '.')
	if lastDot <= 0 {
		return hostHash, hostHash
	}
	prevDot := findLastByte(h[:lastDot], '.')
	if prevDot < 0 {
		return hostHash, hostHash
	}
	return hostHash, hashLower(h[prevDot+1:])
}

// SecVec-owned key/value role bitmasks and policy composition over Minirehs's
// domain-agnostic EvalPathName / EvalArchiveContainer / EvalJSONStructure /
// EvalKVList / EvalDeclBlock / EvalBracketExpr / EvalSplitTail /
// EvalNumericRelation / EvalArrowBinding primitives.
const (
	svKeyRole uint64 = 1 << iota
	svKeyAdmin
	svKeyAction
	svKeyScope
	svKeyMethodOverride
	svKeyContentLength
	svKeyAlg
	svKeyTokenPayload
	svKeyPerm
	svKeyCmd
	svKeyArgs
	svKeyScriptOwner
	svKeyQueryOp
	svKeyQueryExec
	svKeyQueryMatchAll
	svKeyEscapedProto
	svKeyPatchOp
	svKeyPatchPath
	svKeyRPCVer
	svKeyRPCMethod
	svKeyFetchURL
	svKeySecCtx
	svKeyPrivBool
	svKeyEscalateBool
	svKeyCapAdd
	svKeyHostPath
	svKeyMountPath
	svKeyPrice
	svKeyStatus
	svKeyAccess
	svKeyKid
)

const (
	svValHigh uint64 = 1 << iota
	svValLow
	svValBoolTrue
	svValBoolFalse
	svValVerbDelete
	svValVerbMutate
	svValAlgNone
	svValPatchOp
	svValSensitiveMount
	svValCapAdmin
	svValShortCmd
	svValActionDestructive
	svValActionReadOnly
	svValApprovedHigh
	svValApprovedLow
	svValAccessHigh
	svValAccessLow
	svValStatusActive
	svValStatusTerm
	svValRPCVer
)

const (
	svFileExtArchive uint64 = 1 << 11
	svFileExtTar     uint64 = 1 << 12
)

var (
	httpSQLBoolWords = func() *ragel.ASCIIClassifier {
		c, err := ragel.CompileASCIIClassifier([]string{`(?i:or|and|xor)`}, 128)
		if err != nil {
			panic(err)
		}
		return c
	}()

	httpCmdOpWords = func() *ragel.ASCIIClassifier {
		c, err := ragel.CompileASCIIClassifier([]string{
			`(?i:id|whoami|pwd|uname|ls|cat|head|tail|env|printenv|sh|bash|dash|zsh|ksh|cmd|cmd\.exe|powershell|curl|wget|nc|ncat|netcat|ping|nslookup|dig|python|python3|perl|ruby|php|awk|sed|find|chmod|chown|tar|dd|cp|mv|rm|kill|ps|netstat|ifconfig|ipconfig|hostname|groups|getent|dir|type|ver|systeminfo|tasklist|net)`,
			`(?i:wget)`,
			`(?i:curl)`,
		}, 512)
		if err != nil {
			panic(err)
		}
		return c
	}()

	httpPipeShellWords = func() *ragel.ASCIIClassifier {
		c, err := ragel.CompileASCIIClassifier([]string{`(?i:sh|bash|/bin/sh|/bin/bash)`}, 128)
		if err != nil {
			panic(err)
		}
		return c
	}()

	httpJSSinkWords = func() *ragel.ASCIIClassifier {
		c, err := ragel.CompileASCIIClassifier([]string{
			`(?i:alert|prompt|confirm|eval|function|constructor|cookie|domain|location|innerhtml|outerhtml|document|window|settimeout|setinterval|fromcharcode|atob|fetch|sendbeacon|import|execscript|open)`,
		}, 512)
		if err != nil {
			panic(err)
		}
		return c
	}()

	httpPathExtClassifier = fieldplan.CompileWireForms(
		fieldplan.ExecExtensions,
		fieldplan.AlternateExtensions,
		fieldplan.PrimaryExtensions,
		fieldplan.TailExtensions,
		fieldplan.MediaExtensions,
		"(?i:phar)", "(?i:asp|aspx|ashx|asmx)", "(?i:exe|war|dll|bat|cmd|msi)",
		"(?i:htaccess|inc)", "(?i:jspx)", "(?i:jsp)",
		"(?i:gz|bz2|bak|old|orig|tmp)", "(?i:tar)",
	)

	httpPathNameSpec = func() *ragel.PathNameSpec {
		cfgNames, err := ragel.CompileASCIIClassifier([]string{
			`(?i:\.htaccess|\.htpasswd|\.user\.ini|web\.config)`,
		}, 512)
		if err != nil {
			panic(err)
		}
		cfgSuf, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
			{Bit: 0, Text: ".htaccess"}, {Bit: 0, Text: ".user.ini"}, {Bit: 0, Text: "web.config"},
		})
		if err != nil {
			panic(err)
		}
		sensPath, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
			{Bit: 0, Text: "/etc/"}, {Bit: 0, Text: `\etc\`},
			{Bit: 0, Text: "/var/spool/cron"}, {Bit: 0, Text: "/root/"},
		})
		if err != nil {
			panic(err)
		}
		encCtrl := make([]ragel.LiteralBit, len(encodedFilenamePatterns))
		for i, p := range encodedFilenamePatterns {
			encCtrl[i] = ragel.LiteralBit{Bit: 0, Text: p.lit}
		}
		encCtrlMask, err := ragel.CompileLiteralMask(encCtrl)
		if err != nil {
			panic(err)
		}
		dotAlias, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
			{Bit: 0, Text: "\xef\xbc\x8e"}, {Bit: 0, Text: "\xe3\x80\x82"},
			{Bit: 0, Text: "%ef%bc%8e"}, {Bit: 0, Text: "%e3%80%82"},
			{Bit: 0, Text: `\uff0e`}, {Bit: 0, Text: `\u3002`},
		})
		if err != nil {
			panic(err)
		}
		travMask, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
			{Bit: 0, Text: "%2e%2e/"}, {Bit: 0, Text: `%2e%2e\`},
		})
		if err != nil {
			panic(err)
		}
		return &ragel.PathNameSpec{
			ExtClassifier:         httpPathExtClassifier,
			ExactNameClassifier:   cfgNames,
			SuffixMask:            cfgSuf,
			ControlMask:           encCtrlMask,
			DotAliasMask:          dotAlias,
			DotAliasTokens:        []string{"\xef\xbc\x8e", "\xe3\x80\x82", "%ef%bc%8e", "%e3%80%82", `\uff0e`, `\u3002`},
			TraversalMask:         travMask,
			StripTokens:           []string{"%e2%80%8b", `\u200b`},
			PrefixMask:            sensPath,
			SubExprWordClassifier: httpCmdOpWords,
			SyntaxMask:            httpPathSyntaxMask,
			AttrSplitTokens:       httpPathAttrSplitTokens,
			MultibyteQuoteTokens:  httpPathMultibyteQuoteTokens,
			PaddedDotTokens:       httpPathPaddedDotTokens,
			NulEscTokens:          httpPathNulEscTokens,
			MaxBytes:              512,
		}
	}()

	httpArchiveContainerSpec = func() *ragel.ArchiveContainerSpec {
		mustMask := func(terms ...string) *ragel.LiteralMask {
			bits := make([]ragel.LiteralBit, len(terms))
			for i, t := range terms {
				bits[i] = ragel.LiteralBit{Bit: 0, Text: t}
			}
			m, err := ragel.CompileLiteralMask(bits)
			if err != nil {
				panic(err)
			}
			return m
		}
		return &ragel.ArchiveContainerSpec{
			MaxBytes: maxProofBytes,
			MarkerMasks: [4]*ragel.LiteralMask{
				0: mustMask("linkname="),
				1: mustMask("tar ", "typeflag="),
				2: mustMask("symlink", "hardlink", "typeflag=1", "typeflag=2"),
			},
		}
	}()

	httpRuleDocExcludeMask = func() *ragel.LiteralMask {
		m, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
			{Bit: 0, Text: "/opt/demo/calendar.inc"}, {Bit: 0, Text: "/opt/locale/calendar.inc"},
			{Bit: 0, Text: "calendar.cgi"}, {Bit: 0, Text: "calendar.jsp"},
			{Bit: 1, Text: "alert tcp "}, {Bit: 1, Text: "# snort "}, {Bit: 1, Text: "# threat intelligence "},
		})
		if err != nil {
			panic(err)
		}
		return m
	}()

	httpCSSDeclSpec = func() *ragel.DeclBlockSpec {
		keys, err := ragel.CompileASCIIClassifier([]string{
			`(?i:position)`, `(?i:opacity)`, `(?i:pointer-events)`,
		}, 256)
		if err != nil {
			panic(err)
		}
		vals, err := ragel.CompileASCIIClassifier([]string{
			`(?i:fixed|absolute)`, `(?i:0|0\.0|\.0|0%)`, `(?i:none)`,
		}, 256)
		if err != nil {
			panic(err)
		}
		return &ragel.DeclBlockSpec{
			MaxBytes:       4096,
			Delim:          ':',
			SplitSemicolon: true,
			KeyClassifier:  keys,
			ValClassifier:  vals,
			PairRules: []ragel.DeclPairRule{
				{KeyBits: 1 << 0, ValBits: 1 << 0, ValMaskIdx: -1, OutBit: 0}, // position:fixed|absolute
				{KeyBits: 1 << 1, ValBits: 1 << 1, ValMaskIdx: -1, OutBit: 1}, // opacity:0
				{KeyBits: 1 << 2, ValBits: 1 << 2, ValMaskIdx: -1, OutBit: 2}, // pointer-events:none
			},
		}
	}()

	httpHeaderDeclSpec = func() *ragel.DeclBlockSpec {
		keys, err := ragel.CompileASCIIClassifier([]string{
			`(?i:set-cookie|location|content-length|transfer-encoding|x-injected|x-xss-protection|access-control-allow-origin|content-security-policy|strict-transport-security|www-authenticate)`,
			`(?i:content-type|host|x-forwarded-for|x-forwarded-host|x-real-ip|cache-control|refresh|content-disposition)`,
			`(?i:authorization)`,
		}, 512)
		if err != nil {
			panic(err)
		}
		line1Pfx, err := ragel.CompileASCIIClassifier([]string{
			`(?i:http|get|post|put|delete|filename|rule|alert)`,
		}, 256)
		if err != nil {
			panic(err)
		}
		return &ragel.DeclBlockSpec{
			MaxBytes:        4096,
			Delim:           ':',
			KeyClassifier:   keys,
			LinePrefixClass: line1Pfx,
			PairRules: []ragel.DeclPairRule{
				{KeyBits: 1 << 0, ValMaskIdx: -1, RequireAfterLine: true, OutBit: 0},                         // strong header after any break
				{KeyBits: 1 << 1, ValMaskIdx: -1, RequireAfterLine: true, RequireStrongSep: true, OutBit: 1}, // tier-2 header after CRLF/U+2028
			},
		}
	}()

	httpConfigDirectiveSpec = func() *ragel.DeclBlockSpec {
		keys, err := ragel.CompileASCIIClassifier([]string{
			`(?i:php_value|php_admin_value|php_flag|php_admin_flag)`,
			`(?i:sethandler|forcetype|addhandler|addtype)`,
			`(?i:options)`,
			`(?i:errordocument)`,
			`(?i:setenv|setenvif|setenvifnocase)`,
			`(?i:rewritemap|rewriterule)`,
			`(?i:auto_prepend_file|auto_append_file|allow_url_include)`,
		}, 512)
		if err != nil {
			panic(err)
		}
		mustMask := func(terms ...string) *ragel.LiteralMask {
			bits := make([]ragel.LiteralBit, len(terms))
			for i, t := range terms {
				bits[i] = ragel.LiteralBit{Bit: 0, Text: t}
			}
			m, err := ragel.CompileLiteralMask(bits)
			if err != nil {
				panic(err)
			}
			return m
		}
		offVals, err := ragel.CompileASCIIClassifier([]string{
			`(?i:off|none|0|false|null|""|'')`,
		}, 128)
		if err != nil {
			panic(err)
		}
		return &ragel.DeclBlockSpec{
			MaxBytes:        maxProofBytes,
			Delim:           ' ',
			AllowEqFallback: true,
			KeyClassifier:   keys,
			ValClassifier:   offVals,
			ValMasks: [4]*ragel.LiteralMask{
				0: mustMask("auto_prepend_file", "auto_append_file", "allow_url_include", "open_basedir", "include_path"),
				1: mustMask("application/x-httpd-php", "x-httpd-php", "application/x-php", "application/x-httpd-lsphp", "application/x-httpd-cgi", "cgi-script", "php-script"),
				2: mustMask("+execcgi", "execcgi", "+includes"),
				3: mustMask("/uploads/", "/upload/", "/media/", "/tmp/", "redirect_status", "x-bypass", "x-admin", "ld_preload", "txt:", "prg:", ".php", ".phtml", ".cgi", ".jsp", ".asp", "x-httpd-php", "h=", "t="),
			},
			PairRules: []ragel.DeclPairRule{
				{KeyBits: 1 << 0, ValMaskIdx: 0, OutBit: 0},
				{KeyBits: 1 << 1, ValMaskIdx: 1, OutBit: 1},
				{KeyBits: 1 << 2, ValMaskIdx: 2, OutBit: 2},
				{KeyBits: (1 << 3) | (1 << 4) | (1 << 5), ValMaskIdx: 3, OutBit: 3},
				{KeyBits: 1 << 6, RejectValBits: 1 << 0, ValMaskIdx: -1, OutBit: 4},
			},
		}
	}()

	httpSharedKeyRoleByID = func() []uint64 {
		roleByID := make([]uint64, len(argumentKeys)+1)
		for i, kv := range argumentKeys {
			id := i + 1
			switch kv.role {
			case accessRoleMember, userMember, userNameMember, roleListMember:
				roleByID[id] = svKeyRole
			case adminMember, isAdminMember:
				roleByID[id] = svKeyAdmin
			case actionMember:
				roleByID[id] = svKeyAction
			case scopeMember:
				roleByID[id] = svKeyScope
			case methodOverrideMember:
				roleByID[id] = svKeyMethodOverride
			case contentLengthMember:
				roleByID[id] = svKeyContentLength
			case algMember:
				roleByID[id] = svKeyAlg
			case jwtPayloadMember:
				roleByID[id] = svKeyTokenPayload
			case permissionsMember:
				roleByID[id] = svKeyPerm
			case cmdMember, commandMember, instructionMember:
				roleByID[id] = svKeyCmd
			case argsMember:
				roleByID[id] = svKeyArgs
			case scriptsMember:
				roleByID[id] = svKeyScriptOwner
			case queryExecMember:
				roleByID[id] = svKeyQueryExec | svKeyQueryOp
			case queryMatchAllMember:
				roleByID[id] = svKeyQueryMatchAll
			case escapedProtoMember:
				roleByID[id] = svKeyEscapedProto
			case patchOpMember:
				roleByID[id] = svKeyPatchOp
			case pathMember:
				roleByID[id] = svKeyPatchPath | svKeyMountPath
			case jsonrpcMember:
				roleByID[id] = svKeyRPCVer
			case rpcMethodMember:
				roleByID[id] = svKeyRPCMethod
			case fetchURLMember:
				roleByID[id] = svKeyFetchURL
			case securityMember:
				roleByID[id] = svKeySecCtx
			case privilegeMember:
				roleByID[id] = svKeyPrivBool
			case escalationMember:
				roleByID[id] = svKeyEscalateBool
			case addMember, capabilitiesMember:
				roleByID[id] = svKeyCapAdd
			case hostPathMember, volumesMember:
				roleByID[id] = svKeyHostPath
			default:
				if isMongoDollarOperatorRole(kv.role) {
					roleByID[id] = svKeyQueryOp
				}
			}
			switch kv.key {
			case "price", "amount":
				roleByID[id] |= svKeyPrice
			case "kid":
				roleByID[id] |= svKeyKid
			}
		}
		return roleByID
	}()

	httpSharedValClassifier = func() *ragel.ASCIIClassifier {
		c, err := ragel.CompileASCIIClassifier([]string{
			`(?i:admin|administrator|root|superuser|system|owner|write|all|admin:.*|\*|\*:\*)`,
			`(?i:user|guest|member|reader|viewer|read|editor|staff|anon|anonymous|normal)`,
			`(?i:true|1)`,
			`(?i:false|0)`,
			`(?i:delete)`,
			`(?i:put|patch|connect|trace)`,
			`(?i:none)`,
			`(?i:add|replace|remove|move|copy|test)`,
			`(?:/|/proc|/sys|/dev|/etc|/var/run|/var/run/docker\.sock)`,
			`(?i:sys_admin)`,
			`(?i:id|whoami|ls|pwd|uname|cat|env|sh|bash)`,
			`(?i:delete|update|grant|write|drop|destroy|purge|exec|delete_.*|drop_.*)`,
			`(?i:view|read|list|get|show|search)`,
			`(?i:approved|yes|verified)`,
			`(?i:pending|no|unverified|rejected)`,
			`(?i:private|internal|restricted)`,
			`(?i:public|open)`,
			`(?i:active|enabled)`,
			`(?i:deleted|disabled|revoked|banned)`,
			`(?:1\.0|2\.0)`,
		}, 1024)
		if err != nil {
			panic(err)
		}
		return c
	}()

	httpJSONStructureSpec = func() *ragel.JSONStructureSpec {
		mustMask := func(terms ...string) *ragel.LiteralMask {
			bits := make([]ragel.LiteralBit, len(terms))
			for i, t := range terms {
				bits[i] = ragel.LiteralBit{Bit: 0, Text: t}
			}
			m, err := ragel.CompileLiteralMask(bits)
			if err != nil {
				panic(err)
			}
			return m
		}
		return &ragel.JSONStructureSpec{
			MaxBytes:      maxProofBytes,
			KeyVocab:      argumentVocabulary,
			KeyRoleByID:   httpSharedKeyRoleByID,
			ValClassifier: httpSharedValClassifier,
			ValMasks: [4]*ragel.LiteralMask{
				0: mustMask("/bin/sh", "/bin/bash", "cmd.exe", "powershell", "whoami", "id;", ";id", "|id", "$(id)", "`id`", "curl ", "wget ", "nc ", "bash -", "sh -c", "python -c", "perl -e", "cat /etc/", "rm -rf", "uname -", "--upload-pack=", "--receive-pack=", "--to-command=", "--use-compress-program=", "--rsh-command=", "--unzip-command=", "--checkpoint-action=exec=", "-exec ", "-o proxycommand="),
				1: mustMask(" union ", " select ", "' or ", "\" or ", "1=1", "sleep(", "pg_sleep(", "waitfor "),
				2: mustMask("this.isadmin", "this.password", "sleep(", "return true", "return 1", "function()", "'; return ", "' || '1'=='1", "' || 1==1", "script load "),
				3: mustMask("/../", "/..", `\..\`, "..", "/etc/", "/proc/", "__proto__", "constructor/prototype", "constructor"),
			},
			Fold:               scalarFoldPlan,
			Reference:          destinationSyntax,
			ArrayConflictRoles: svKeyRole,
			ArrayConflictPair:  [2]uint64{svValHigh, svValLow},
			Rules: []ragel.JSONPairRule{
				{KeyRole: svKeyMethodOverride, ValClassBits: svValVerbDelete, ValMaskIdx: -1, OutBit: 0},                                       // 0: smuggle method override
				{KeyRole: svKeyAlg, ValClassBits: svValAlgNone, ValMaskIdx: -1, OutBit: 1},                                                     // 1: alg=none
				{KeyRole: svKeyTokenPayload, ValMaskIdx: -1, OutBit: 2},                                                                        // 2: token payload present
				{KeyRole: svKeyKid, ValMaskIdx: 3, OutBit: 3},                                                                                  // 3: kid traversal/sensitive path
				{KeyRole: svKeyRole | svKeyAdmin, ValClassBits: svValHigh | svValBoolTrue, RequireEscapedKey: true, ValMaskIdx: -1, OutBit: 4}, // 4: escaped auth key
				{KeyRole: svKeyQueryOp, RequireEscapedKey: true, ValMaskIdx: -1, OutBit: 5},                                                    // 5: escaped query op
				{KeyRole: svKeyQueryExec | svKeyQueryMatchAll, ValMaskIdx: -1, OutBit: 6},                                                      // 6: query exec/matchall
				{KeyRole: svKeyEscapedProto, RequireEscapedKey: true, ValMaskIdx: -1, OutBit: 7},                                               // 7: escaped proto
				{KeyRole: svKeyCmd, ValMaskIdx: 0, OutBit: 8},                                                                                  // 8: cmd value
				{ParentRole: svKeyScriptOwner, ValMaskIdx: 0, OutBit: 8},                                                                       // 8: scripts.* cmd value
				{KeyRole: svKeyArgs, RequireInArray: true, ValMaskIdx: 0, OutBit: 8},                                                           // 8: args[] exec option
				{KeyRole: svKeyAction, RequireInArray: true, ValMaskIdx: 1, OutBit: 9},                                                         // 9: action[] SQL predicate
				{KeyRole: svKeyPatchOp, ValClassBits: svValPatchOp, ValMaskIdx: -1, OutBit: 10},                                                // 10: json-patch op
				{KeyRole: svKeyPatchPath, ValMaskIdx: 3, OutBit: 11},                                                                           // 11: json-patch bad path
				{KeyRole: svKeyRPCVer, ValClassBits: svValRPCVer, ValMaskIdx: -1, OutBit: 12},                                                  // 12: jsonrpc version
				{KeyRole: svKeyRPCMethod, ValMaskIdx: 3, OutBit: 13},                                                                           // 13: jsonrpc bad method
				{KeyRole: svKeyFetchURL, RequireNonPublicRef: true, ValMaskIdx: -1, OutBit: 14},                                                // 14: SSRF fetch URL
				{KeyRole: svKeyPrivBool | svKeyEscalateBool, ParentRole: svKeySecCtx, ValClassBits: svValBoolTrue, ValMaskIdx: -1, OutBit: 15}, // 15: k8s priv
				{KeyRole: svKeyCapAdd, RequireInArray: true, ValClassBits: svValCapAdmin, ValMaskIdx: -1, OutBit: 15},                          // 15: SYS_ADMIN
				{KeyRole: svKeyMountPath, ParentRole: svKeyHostPath, ValClassBits: svValSensitiveMount, ValMaskIdx: -1, OutBit: 15},            // 15: hostPath mount
				{ValMaskIdx: 2, OutBit: 16},                            // 16: NoSQL scalar string
				{RequireInnerDollar: true, ValMaskIdx: -1, OutBit: 17}, // 17: double-encoded JSON dollar
			},
		}
	}()

	httpKVListSpec = func() *ragel.KVListSpec {
		words := make([]string, 0, len(argumentKeys)+5)
		roles := make([]uint64, 1, len(argumentKeys)+6)
		for i, kv := range argumentKeys {
			words = append(words, kv.key)
			roles = append(roles, httpSharedKeyRoleByID[i+1])
		}
		for _, pk := range []string{"price", "unit_price", "amount", "total", "cost"} {
			words = append(words, pk)
			roles = append(roles, svKeyPrice)
		}
		vocab, err := ragel.CompileTextVocabulary(words, true, "", nil)
		if err != nil {
			panic(err)
		}
		return &ragel.KVListSpec{
			MaxBytes:      maxProofBytes,
			KeyVocab:      vocab,
			KeyRoleByID:   roles,
			ValClassifier: httpSharedValClassifier,
			Percent:       viewPctFormKeepNul,
			Rules: []ragel.KVPairRule{
				{KeyRole: svKeyMethodOverride, ValClassA: svValVerbDelete, OutBit: 0},
				{KeyRole: svKeyMethodOverride, ValClassA: svValVerbDelete | svValVerbMutate, RequireBracketOrSemi: true, RequireDistinctVals: true, OutBit: 1},
				{KeyRole: svKeyRole | svKeyScope | svKeyPerm, ValClassA: svValHigh, ValClassB: svValLow, RequireBracketOrSemi: true, OutBit: 2},
				{KeyRole: svKeyAdmin, ValClassA: svValBoolTrue, ValClassB: svValBoolFalse, RequireBracketOrSemi: true, OutBit: 2},
				{KeyRole: svKeyAction, ValClassA: svValActionDestructive, ValClassB: svValActionReadOnly, RequireBracketOrSemi: true, OutBit: 2},
				{KeyRole: svKeyPrice, MinNumericRatio: 10, OutBit: 2},
				{KeyRole: svKeyCmd, ValClassA: svValShortCmd, RequireBracketOrSemi: true, RequireDistinctVals: true, OutBit: 2},
				{KeyRole: svKeyAdmin, ValClassA: svValBoolTrue, RequireAfterSemi: true, OutBit: 3},
				{KeyRole: svKeyRole, ValClassA: svValHigh, RequireAfterSemi: true, OutBit: 3},
			},
		}
	}()

	httpSplitTailSpecs = func() [4]ragel.SplitTailSpec {
		tmplMask, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
			{Bit: 0, Text: "{{"}, {Bit: 0, Text: "${"}, {Bit: 0, Text: "#{"}, {Bit: 0, Text: "<%"},
		})
		if err != nil {
			panic(err)
		}
		var arr [4]ragel.SplitTailSpec
		for i := 0; i < 4; i++ {
			arr[i] = ragel.SplitTailSpec{
				MaxBytes:            24576,
				MinPrefixLen:        256,
				WordClassifier:      httpCmdOpWords,
				PipeRightClassifier: httpPipeShellWords,
				TailMask:            tmplMask,
				Percent:             viewPctFormUTF8,
				DecodeForm:          i&1 != 0,
				DecodeJSON:          i&2 != 0,
			}
		}
		return arr
	}()

	httpArrowOuterMask = func() *ragel.LiteralMask {
		m, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
			{Bit: 0, Text: "exposeinmainworld("},
			{Bit: 1, Text: ".on("},
			{Bit: 1, Text: ".handle("},
		})
		if err != nil {
			panic(err)
		}
		return m
	}()
)
