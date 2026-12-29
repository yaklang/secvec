//go:build minirehs_regions

package vecplan

import "github.com/yaklang/minirehs/ragel"

// TransportSignals maps one folded match to each applicable feature.
// Only the decision layer assigns a family or changes a verdict.
type TransportSignals struct {
	Base, Nested *ragel.LiteralMask
}

func ScalarSignals() TransportSignals { return TransportSignals{fieldSignals, nestedSignals} }

func (s TransportSignals) DeclareRecord(b *ragel.Builder, next *ragel.PercentPlan, limit int) error {
	return b.ObservePercentContinuation(next, limit, s.Base)
}

const (
	SignalXSS = iota
	SignalSQL
	SignalCMD
	SignalSSTI
	SignalPath
	SignalSSRF
	SignalXXE
	SignalDeser
	SignalUpload
	SignalWebShell
	SignalCRLF
	SignalLDAP
)

var fieldSignals = func() *ragel.LiteralMask {
	var spec []ragel.LiteralBit
	add := func(bit int, terms ...string) {
		for _, t := range terms {
			spec = append(spec, ragel.LiteralBit{Bit: bit, Text: t})
		}
	}
	add(SignalXSS,
		"vbscript:", "data:text/html", "+adw-script",
		"<base href=", "<base\thref=",
		"<img name='cookie'", "<img name=\"cookie\"",
		"?callback=window.name", "callback=window.name",
	)
	add(SignalSQL,
		"union select", "union all select",
		"waitfor delay", "pg_sleep(", "benchmark(", "extractvalue(",
		"updatexml(", "into outfile", "into dumpfile",
		"load_file(", "' or '1'='1", "\" or \"1\"=\"1", "1' or 1=1",
		"'; drop ", "'; select ", "from(select",
	)
	add(SignalCMD,
		"$(id)", "`id`", ";id;", ";id\n", "|id\n", "; id", "| id", "&& pwd", "&& id",
		"$(whoami)", "`whoami`", ";whoami", "|whoami", "; whoami", "| whoami",
		"/bin/sh -", "/bin/bash -", "cmd.exe /c", "powershell -",
		"cat /etc/passwd", "wget http", "curl http", "nc -e", "bash -i",
		"$ifs", "xp_cmdshell", "rm -rf /", "getent passwd",
		"\u2029pwd", "\u2028pwd", "\nwhoami",
	)
	add(SignalSSTI,
		"{{7*7}}", "${7*7}", "#{7*7}", "<%= 7*7 %>",
		"__subclasses__", "__globals__", "__builtins__",
		`\137\137class`, `\137\137mro`, `\137\137globals`, `\137\137builtins`, `\137\137subclasses`,
		`\\137\\137class`, `\\137\\137mro`, `\\137\\137globals`, `\\137\\137builtins`,
		`\x5f\x5fclass`, `\x5f\x5fmro`, `\x5f\x5fglobals`, `\x5f\x5fbuiltins`,
		`\\x5f\\x5fclass`, `\\x5f\\x5fmro`, `\\x5f\\x5fglobals`, `\\x5f\\x5fbuiltins`,
		"${jndi:", "#{t(java.", "${t(java.", "@ognl.",
		"freemarker.template.utility", "<#assign",
	)
	add(SignalPath,
		"php://filter", "php://input", "file:///etc/",
	)
	add(SignalSSRF,
		"http://169.254.169.254", "gopher://127.0.0.1", "dict://127.0.0.1",
		"http://metadata.google.internal", "http://100.100.100.200",
	)
	add(SignalXXE, "<!entity", "system \"file://", "system 'file://", "xi:include")
	add(SignalDeser, "objectdataprovider", "invokertransformer", "ysoserial", "__halt_compiler()")
	add(SignalUpload,
		"php_admin_value", "addtype application/x-httpd-php",
		"allow_url_include=on",
		"options +includes", "errordocument 404 /uploads/", "setenvif user-agent",
		"scriptprocessor=", "validaterequest=\"false\"", "::$data", ".php%00.",
	)
	add(SignalWebShell,
		"eval($_", "system($_", "passthru($_", "shell_exec($_", "<%@ page",
		"runtime.getruntime().exec", "<% eval ", "<%eval ", "<%@ webhandler",
		"vm.runinnewcontext", "groovyshell", "loadstring(", "kernel.send(",
		"require('child_process')", "require(\"child_process\")", "eval(compile(",
		"@{ var ", "system.io.file.readalltext", "'sys'.'tem'", "chr(115).chr(121)",
	)
	add(SignalCRLF, "\r\nset-cookie:", "\r\nlocation:", "\r\nx-injected:", "\u2028set-cookie:", "\u2029set-cookie:")
	add(SignalLDAP, ")(|(uid=*", ")(|(cn=*", "*)(uid=*))(|(uid=*", ")(&(objectclass=*", "1.2.840.113556",
		`eval "return `, `eval 'return `, "redis.call(", "evalsha ", "script load ", "'; return ", "' || '1'=='1", "' || 1==1",
	)
	m, err := ragel.CompileLiteralMask(spec)
	if err != nil {
		panic(err)
	}
	return m
}()

var nestedSignals = func() *ragel.LiteralMask {
	var spec []ragel.LiteralBit
	add := func(bit int, terms ...string) {
		for _, t := range terms {
			spec = append(spec, ragel.LiteralBit{Bit: bit, Text: t})
		}
	}
	add(SignalXSS,
		"<script", "</script",
		"onerror=", "onload=", "onfocus=", "onmouseover=",
		"document.cookie", "alert(", "prompt(", "confirm(",
	)
	add(SignalSQL, "select * from", "select 1 from", "sleep(", "information_schema", " or 1=1", "declare @")
	add(SignalCMD, "whoami", "/bin/sh", "/bin/bash", "cmd.exe", "powershell", "id;", "ls -la", "uname -a", "quit\r\n", "rcpt to:")
	add(SignalSSTI, "{{config", "__class__", "#context")
	add(SignalSSRF, "http://127.0.0.1", "http://localhost", "http://[::1]")
	add(SignalWebShell, "<?php")
	add(SignalLDAP, "$where", "db.", "(uid=", "1.2.840.113556", ":2.5.13.")
	m, err := ragel.CompileLiteralMask(spec)
	if err != nil {
		panic(err)
	}
	return m
}()
