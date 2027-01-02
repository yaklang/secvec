//go:build minirehs_regions

package vecplan

import "github.com/yaklang/minirehs/ragel"

// Pure single-pass C99 passive LiteralMask bits (evaluated in-band during C99
// Teddy/AC scanning; never alters ZeroDecisionEffects).
const (
	LexDotDot = iota
	LexSpaceDot
	LexSemiDot
	LexDoubleDash
	LexDoubleQuote
	LexProtoSep
	LexSemiSpace
	LexSemiDash
	LexBslashDotDot
	LexEscLF
	LexPctCRLF
	LexPctMakoOpen
	LexMyBatisDirect
	LexMyBatisIf
	LexMyBatisAt
	LexSysParen
	LexAtTypeClass
	LexPct25
	LexHeaderSpoof
	LexUploadConfig
	LexUploadExcerpt
	LexServerScript
	LexResPathDanger
	LexResPathProtoRel
	LexObjTmplDanger
	LexScalarTmplDanger
	LexCmdRecordDanger
	LexCookieNameTok
	LexPugExt
	LexQueryOp
)

var fieldLexMask = func() *ragel.LiteralMask {
	var spec []ragel.LiteralBit
	add := func(bit int, terms ...string) {
		for _, t := range terms {
			spec = append(spec, ragel.LiteralBit{Bit: bit, Text: t})
		}
	}
	add(LexDotDot, "..")
	add(LexSpaceDot, " .")
	add(LexSemiDot, ";.")
	add(LexDoubleDash, "--")
	add(LexDoubleQuote, "''")
	add(LexProtoSep, "://")
	add(LexSemiSpace, "; ")
	add(LexSemiDash, ";--", "; --")
	add(LexBslashDotDot, `\..`)
	add(LexEscLF, `\n`)
	add(LexPctCRLF, "%0d", "%0a")
	add(LexPctMakoOpen, "%3c%25def", "%3c%25call")
	add(LexMyBatisDirect, "#{", "<include", "<selectkey")
	add(LexMyBatisIf, "#if(")
	add(LexMyBatisAt, "@{")
	add(LexSysParen, "system (")
	add(LexAtTypeClass, "@type", "@class")
	add(LexPct25, "%25")
	add(LexHeaderSpoof,
		"transfer-encoding:", "content-length:", "host :", "host\t:",
		":method:", ":authority:", ":path:", ":scheme:", ":setting:", ":rst-stream:",
	)
	add(LexUploadConfig,
		"php_value", "php_admin_value", "php_flag", "php_admin_flag",
		"addhandler application/x-httpd-php", "addtype application/x-httpd-php",
		"sethandler application/x-httpd-php", "forcetype application/x-httpd-php",
		"auto_prepend_file", "auto_append_file", "allow_url_include",
		"options +includes", "scriptprocessor=", "validaterequest=\"false\"",
	)
	add(LexUploadExcerpt,
		"content-disposition:", "filename=", "upload_progress",
	)
	add(LexServerScript,
		"<?php", "<?=", "<%@", "<%!", "<script runat=",
		"eval($_", "system($_", "passthru($_", "shell_exec($_", "assert($_",
		"runtime.getruntime().exec", "processbuilder",
	)
	add(LexResPathDanger,
		"/etc/passwd", "/etc/shadow", "/etc/hosts", "/etc/group", "/etc/issue",
		"/proc/self/", "/proc/1/", "win.ini", "boot.ini", "system32/",
		"web-inf/", "meta-inf/", ".htaccess", ".htpasswd", ".user.ini",
		"/web.config", "\\web.config", "/.env", "\\.env", ".git/config", "id_rsa", "id_ed25519",
		"php://", "phar://", "expect://", "file:///", "jar:http", "netdoc:",
		"zip://", "compress.zlib://", "data://",
	)
	add(LexResPathProtoRel, "gopher://", "dict://", "ldap://", "ldaps://", "tftp://")
	add(LexObjTmplDanger,
		"!!javax.", "!!java.", "!ruby/object:",
		"!!python/object", "objectdataprovider", "invokertransformer",
		"class.module.classloader", "__proto__", "constructor.prototype",
		"<java>", "<object class=", "<void method=",
	)
	add(LexScalarTmplDanger,
		"{{", "<%", "${", "#{", "*{", "@{",
	)
	add(LexCmdRecordDanger,
		"/bin/sh", "/bin/bash", "cmd.exe", "powershell", "whoami",
		"curl ", "wget ", "nc -", "bash -i", "python -c", "perl -e",
		"$ifs", "xp_cmdshell",
	)
	add(LexCookieNameTok, "filename", "file-name", "file_name")
	add(LexPugExt, ".pug", ".jade")
	add(LexQueryOp, "evalsha ", "script load ", "redis.call(")
	m, err := ragel.CompileLiteralMask(spec)
	if err != nil {
		panic(err)
	}
	return m
}()

// Pure single-pass C99 passive TrackClassifier bits (compiled into cPureDFAMask).

// FieldLexicon is the immutable mask registered with the field scanner.
// Read the committed bits for each track separately. Matches is for
// independent inputs without an existing field projection.
func FieldLexicon() *ragel.LiteralMask { return fieldLexMask }
