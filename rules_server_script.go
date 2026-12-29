package secvec

import "github.com/yaklang/minirehs/ragel"

var phpSuperglobalOpenPrefix = func() *ragel.ASCIIClassifier {
	c, err := ragel.CompileASCIIClassifier([]string{
		`(?i:\$_(?:get|post|request|cookie)\[)`,
	}, 256)
	if err != nil {
		panic(err)
	}
	return c
}()

func hasFenceMarkers(b []byte) bool {
	for i := 0; i+2 < len(b); i++ {
		if (b[i] == '`' && b[i+1] == '`' && b[i+2] == '`') || (b[i] == '~' && b[i+1] == '~' && b[i+2] == '~') {
			return true
		}
	}
	return false
}

func isIdentByteASCII(c byte) bool {
	return isASCIIAlphaByte(c) || jsonDigit(c) || c == '_'
}

func trimLeftWS(b []byte) []byte {
	for len(b) > 0 && trimWSLUT[b[0]] {
		b = b[1:]
	}
	return b
}

// seekToken performs an allocation-free case-insensitive search for a lowercase ASCII needle.
func seekToken(b []byte, needle string) int {
	return fastSeekLowerNeedle(b, needle)
}

func hasToken(b []byte, needle string) bool {
	return seekToken(b, needle) >= 0
}

// hasWordToken requires a non-identifier boundary before needle (e.g., rejects ProcessRequest(...) for "request(").
func hasWordToken(b []byte, needle string) bool {
	off := 0
	for off <= len(b)-len(needle) {
		idx := seekToken(b[off:], needle)
		if idx < 0 {
			return false
		}
		pos := off + idx
		if pos == 0 || !isIdentByteASCII(b[pos-1]) {
			return true
		}
		off = pos + 1
	}
	return false
}

func hasCompactPair(b []byte, left, right string) bool {
	for i := 0; i < len(b); i++ {
		if b[i] == ' ' || b[i] == '\t' {
			continue
		}
		if !sliceHasPrefixASCII(b[i:], left) {
			continue
		}
		k := i + len(left)
		for k < len(b) && (b[k] == ' ' || b[k] == '\t') {
			k++
		}
		if sliceHasPrefixASCII(b[k:], right) {
			return true
		}
	}
	return false
}

func serverScriptProof(raw []byte) scalarProof {
	if len(raw) < 6 || len(raw) > maxProofBytes {
		return scalarProof{}
	}
	m := computeBytePresenceMask(raw)
	return serverScriptProofMasked(raw, &m)
}

// Use only necessary delimiters from the same track. An enclosing mask
// may include extra whitespace removed by trimScalar.
func serverScriptProofMasked(raw []byte, m *[4]uint64) scalarProof {
	if len(raw) < 6 || len(raw) > maxProofBytes {
		return scalarProof{}
	}
	tag := m[0]&(1<<'<'|1<<'%') == 1<<'<'|1<<'%'
	phpTag := m[0]&(1<<'<'|1<<'?') == 1<<'<'|1<<'?'
	razor := maskHas(m, '@') && maskHas(m, '{') && maskHas(m, '}')
	backtick := maskHas(m, '`') && (phpTag || maskHas(m, '#') || maskHas(m, '$'))
	dynamic := (maskHas(m, '$') || maskHas(m, '\\') && maskLetter(m, 'x')) && (maskHas(m, '(') || maskHas(m, '`') || phpTag)
	call := len(raw) <= 512 && maskHas(m, '(')
	const hyphenated = 1<<'-' | 1<<' '
	low1 := m[1] | ((m[1] & 0x07fffffe) << 32)
	const psOrWebMaskA = (uint64(1) << ('w' - 64)) | (uint64(1) << ('i' - 64))
	const psOrWebMaskB = (uint64(1) << ('c' - 64)) | (uint64(1) << ('e' - 64))
	shell := len(raw) <= 512 && (m[0]&hyphenated == hyphenated && (low1&psOrWebMaskA != 0 && low1&psOrWebMaskB != 0) && (maskHas(m, '.') || maskLetter(m, 'x')) ||
		maskHas(m, '|') && maskHas(m, ':') && maskHas(m, '/') ||
		maskHas(m, '$') && maskHas(m, ';') && maskHas(m, '`'))
	if !tag && !phpTag && !razor && !backtick && !dynamic && !call && !shell {
		return scalarProof{}
	}
	if (maskHas(m, 0x60) || maskHas(m, '~')) && hasFenceMarkers(raw) {
		return scalarProof{}
	}
	t := trimLeftWS(raw)
	if sliceHasPrefixASCII(t, "rule ") || sliceHasPrefixASCII(t, "alert tcp ") ||
		sliceHasPrefixASCII(t, "# snort ") || sliceHasPrefixASCII(t, "# threat intelligence ") {
		return scalarProof{}
	}

	// 1. Classic ASP, ASP.NET ASHX/ASMX/Assembly directives, and JSP scriptlets (<% ... %>)
	if tag && seekToken(raw, "<%") >= 0 {
		if seekToken(raw, "<%@") >= 0 {
			if hasToken(raw, "webservice") && (hasToken(raw, "language=") || hasToken(raw, "class=")) {
				return scalarProof{ClassCodeWebShell, "aspnet_webservice_directive"}
			}
			if hasToken(raw, "assembly") && hasToken(raw, "src=") {
				return scalarProof{ClassCodeWebShell, "aspnet_assembly_directive"}
			}
			if hasToken(raw, "webhandler") && (hasToken(raw, "language=") || hasToken(raw, "class=")) {
				if endDir := seekToken(raw, "%>"); endDir >= 0 {
					after := trimScalar(raw[endDir+2:])
					if len(after) == 0 || hasEmptyProcessRequestStub(after) ||
						hasWordToken(after, "request[") || hasWordToken(after, "request(") || hasWordToken(after, "request.") ||
						hasToken(after, "process.start") || hasToken(after, "file.read") || hasToken(after, "file.write") ||
						hasToken(after, "file.delete") || hasToken(after, "server.mappath") || hasToken(after, "createobject") ||
						hasToken(after, "wscript.shell") || hasToken(after, "frombase64string") || hasToken(after, "assembly.load") ||
						hasToken(after, "cmd.exe") {
						return scalarProof{ClassCodeWebShell, "aspnet_webhandler_shell"}
					}
				}
			}
		}
		rem := raw
		for len(rem) >= 4 {
			openIdx := seekToken(rem, "<%")
			if openIdx < 0 {
				break
			}
			afterOpen := rem[openIdx+2:]
			closeIdx := seekToken(afterOpen, "%>")
			if closeIdx < 0 {
				break
			}
			tagBody := trimScalar(afterOpen[:closeIdx])
			rem = afterOpen[closeIdx+2:]
			if len(tagBody) == 0 || tagBody[0] == '@' {
				continue
			}
			isExpr := tagBody[0] == '='
			if isExpr {
				tagBody = trimScalar(tagBody[1:])
			}
			if hasToken(tagBody, "wscript.shell") || hasToken(tagBody, "createobject(") ||
				hasToken(tagBody, "scripting.filesystemobject") || hasToken(tagBody, "adodb.stream") ||
				hasToken(tagBody, "process.start(") || hasToken(tagBody, "runtime.getruntime") ||
				hasToken(tagBody, "processbuilder") || hasToken(tagBody, "classloader") ||
				hasToken(tagBody, ".loadclass(") || hasToken(tagBody, "file.readalltext(") ||
				hasToken(tagBody, "file.readallbytes(") || hasToken(tagBody, "file.writealltext(") ||
				(hasToken(tagBody, "java.io.") && (hasToken(tagBody, "request.getparameter") || hasToken(tagBody, "request.getheader"))) ||
				hasToken(tagBody, "executeglobal") ||
				hasWordToken(tagBody, "eval(") || hasWordToken(tagBody, "eval ") ||
				hasWordToken(tagBody, "execute(") || hasWordToken(tagBody, "execute ") {
				return scalarProof{ClassCodeWebShell, "asp_jsp_scriptlet_exec"}
			}
			if !isExpr && hasToken(tagBody, "response.write") &&
				(hasWordToken(tagBody, "request[") || hasWordToken(tagBody, "request(") || hasWordToken(tagBody, "request.")) {
				return scalarProof{ClassCodeWebShell, "asp_request_reflection"}
			}
		}
	}

	// ASP.NET Razor code block reading HTTP request parameters (@{ ... Request[...] ... })
	if sliceHasPrefixASCII(t, "@{") && sliceHasSuffixASCII(trimScalar(raw), "}") &&
		(hasWordToken(t, "request[") || hasWordToken(t, "request.form") ||
			hasWordToken(t, "request.querystring") || hasToken(t, "process.start") || hasToken(t, "wscript.shell")) {
		return scalarProof{ClassCodeWebShell, "razor_request_block"}
	}

	// JSP Expression Language parameter sink
	if maskHas(m, '$') && maskHas(m, '{') && maskHas(m, '.') && hasToken(raw, "${pagecontext.request.") &&
		(hasToken(raw, "getparameter") || hasToken(raw, "parametervalues") || hasToken(raw, "getheader")) {
		return scalarProof{ClassCodeWebShell, "jsp_el_request_sink"}
	}

	// PHP tag enclosing backtick OS command execution (e.g. <?= `...`; ?> or <?php `...`; ?>)
	if phpTag && maskHas(m, '>') && maskHas(m, '`') &&
		(hasToken(raw, "<?php") || hasToken(raw, "<?=")) && hasToken(raw, "?>") {
		if b1 := findByte(raw, '`'); b1 >= 0 {
			if b2 := findByte(raw[b1+1:], '`'); b2 > 0 && b2 <= 128 {
				return scalarProof{ClassCodeWebShell, "php_backtick_exec"}
			}
		}
	}

	// Ruby string-interpolated backtick command (`#{...}` or "...#{`...`}...")
	if len(raw) <= 512 && maskHas(m, '`') && maskHas(m, '#') && maskHas(m, '{') && hasToken(raw, "#{") {
		if b1 := findByte(raw, '`'); b1 >= 0 {
			if b2 := findByte(raw[b1+1:], '`'); b2 > 0 {
				bt := raw[b1+1 : b1+1+b2]
				if hasToken(bt, "#{") {
					return scalarProof{ClassCodeWebShell, "ruby_backtick_interp"}
				}
			}
		}
		if idx := seekToken(raw, "#{"); idx >= 0 {
			if end := findByte(raw[idx+2:], '}'); end > 1 {
				inner := raw[idx+2 : idx+2+end]
				if b1 := findByte(inner, '`'); b1 >= 0 && findByte(inner[b1+1:], '`') > 0 {
					return scalarProof{ClassCodeWebShell, "ruby_interp_backtick"}
				}
			}
		}
	}

	// 2. PHP dynamic variable-function, superglobal call, backtick, GIF polyglot, braced/hex dynamic call
	if dynamic {
		if maskHas(m, '$') && maskHas(m, '_') && maskHas(m, '[') && maskHas(m, ']') && maskHas(m, '(') {
			var seenSuper uint64
			for pos := 0; pos+6 < len(raw); {
				rel := findByte(raw[pos:], '$')
				if rel < 0 {
					break
				}
				p := pos + rel
				pos = p + 1
				if bits, end := phpSuperglobalOpenPrefix.LongestPrefix(raw[p:]); bits != 0 {
					if seenSuper&bits != 0 {
						continue
					}
					seenSuper |= bits
					if rb := findByte(raw[p+end:], ']'); rb >= 0 {
						tail := trimLeftWS(raw[p+end+rb+1:])
						if len(tail) > 0 && tail[0] == '(' {
							return scalarProof{ClassCodeWebShell, "php_superglobal_call"}
						}
					}
				}
			}
		}
		if maskHas(m, '`') && (maskHas(m, '$') || maskHas(m, '#')) {
			if b1 := findByte(raw, '`'); b1 >= 0 {
				if b2 := findByte(raw[b1+1:], '`'); b2 > 0 {
					bt := raw[b1+1 : b1+1+b2]
					if hasToken(bt, "$_get") || hasToken(bt, "$_post") || hasToken(bt, "$_request") ||
						hasToken(bt, "$_cookie") || hasToken(bt, "$argv[") || hasToken(bt, "#{") {
						return scalarProof{ClassCodeWebShell, "backtick_input_exec"}
					}
				}
			}
		}
		if phpTag && maskHas(m, '$') && maskHas(m, '_') && (raw[0]|32) == 'g' &&
			(sliceHasPrefixASCII(raw, "gif89a") || sliceHasPrefixASCII(raw, "gif87a")) && hasToken(raw, "<?") &&
			(hasToken(raw, "$_get") || hasToken(raw, "$_post") || hasToken(raw, "$_request") || hasToken(raw, "$_cookie")) {
			return scalarProof{ClassCodeWebShell, "gif_php_polyglot"}
		}
		if maskHas(m, '$') && maskHas(m, '{') && maskHas(m, '}') && maskHas(m, '(') {
			if p := seekToken(raw, "${"); p >= 0 {
				if rb := findByte(raw[p+2:], '}'); rb > 0 {
					expr := raw[p+2 : p+2+rb]
					tail := trimLeftWS(raw[p+2+rb+1:])
					if len(tail) > 0 && tail[0] == '(' && (findByte(expr, '.') >= 0 || hasToken(expr, "$_") || hasToken(expr, `\x`)) {
						return scalarProof{ClassCodeWebShell, "php_braced_dynamic_call"}
					}
				}
			}
		}
		if maskHas(m, '\\') && maskLetter(m, 'x') && maskHas(m, '(') && maskHas(m, ')') && m[0]&(1<<'"'|1<<'\'') != 0 {
			if (hasToken(raw, `("\x`) || hasToken(raw, `('\x`)) && (hasToken(raw, `)("`) || hasToken(raw, `)('`)) {
				return scalarProof{ClassCodeWebShell, "php_hex_dynamic_call"}
			}
		}
		if maskHas(m, '$') && maskHas(m, '=') && maskHas(m, ';') && maskHas(m, '(') && phpVarFuncProof(raw) {
			return scalarProof{ClassCodeWebShell, "php_dynamic_varfunc"}
		}
	}

	// 3. A single compiled matcher owns all of the bounded runtime
	// literals. Preserve the order of the proofs and the left boundary
	// checks for words (including a later occurrence of the same word).
	if !call && !shell {
		return scalarProof{}
	}
	if !canMatchRuntimeScriptTokens(m) {
		return scalarProof{}
	}
	flags := runtimeTokens.matchesMasked(raw, m)
	if flags == 0 {
		return scalarProof{}
	}
	has := func(bit uint) bool { return flags&(uint64(1)<<bit) != 0 }
	if call {
		switch {
		case has(rtChild) && !has(rtBridge) &&
			(has(rtSpawn) || has(rtChildImport) && has(rtSpawnWord) &&
				(hasWordToken(raw, "exec(") || hasWordToken(raw, "execsync(") || hasWordToken(raw, "spawn(") ||
					hasWordToken(raw, "spawnsync(") || hasWordToken(raw, "execfile(") || hasWordToken(raw, "execfilesync("))):
			return scalarProof{ClassCodeWebShell, "node_child_process"}
		case has(rtVM) && has(rtContext):
			return scalarProof{ClassCodeWebShell, "node_vm_eval"}
		case has(rtConstructor) && (has(rtReturn) || has(rtProcess)):
			return scalarProof{ClassCodeWebShell, "node_constructor_escape"}
		case has(rtFunction) && (has(rtReturn) || has(rtChild)):
			return scalarProof{ClassCodeWebShell, "node_function_process"}
		case has(rtBinding) && has(rtSync):
			return scalarProof{ClassCodeWebShell, "node_process_binding"}
		case has(rtBuffer) && has(rtBase64), has(rtFromCharCode) && hasWordToken(raw, "eval("):
			return scalarProof{ClassCodeWebShell, "node_eval_obfuscated"}
		case has(rtGroovyCall) && has(rtGroovyEval):
			return scalarProof{ClassCodeWebShell, "groovy_shell_eval"}
		case has(rtEval) && (hasWordToken(raw, "eval.me(") || hasWordToken(raw, "eval.x(") || hasWordToken(raw, "eval.xy(")),
			has(rtThisEval) && m[0]&(1<<'"'|1<<'\'') != 0 && hasWordToken(raw, "this.evaluate("):
			return scalarProof{ClassCodeWebShell, "groovy_eval_me"}
		case has(rtExecute) && (len(t) > 0 && (t[0] == '"' || t[0] == '\'') || has(rtGroovy)):
			return scalarProof{ClassCodeWebShell, "groovy_string_execute"}
		case has(rtLoad) && has(rtChain) && hasWordToken(raw, "loadstring("):
			return scalarProof{ClassCodeWebShell, "lua_loadstring_exec"}
		case has(rtOSCommand) && hasWordToken(raw, "os.execute("), has(rtRequire):
			return scalarProof{ClassCodeWebShell, "lua_os_execute"}
		case has(rtKernel):
			return scalarProof{ClassCodeWebShell, "ruby_kernel_eval"}
		case has(rtOpenPipe) && has(rtRead):
			return scalarProof{ClassCodeWebShell, "ruby_pipe_open"}
		case has(rtPython), has(rtPopenImport) && has(rtPopen),
			has(rtLoader) && has(rtOS), has(rtImport) && has(rtSystem),
			has(rtCompile) && has(rtCompileMode) && hasWordToken(raw, "compile("):
			return scalarProof{ClassCodeWebShell, "python_eval_shell"}
		case has(rtPerl), has(rtOpen) && has(rtPipe) && maskHas(m, ';') && hasWordToken(raw, "open("),
			has(rtMyVar) && perlExecProof(raw):
			return scalarProof{ClassCodeWebShell, "perl_pipe_exec"}
		}
	}
	if shell && has(rtMyVar) && perlExecProof(raw) {
		return scalarProof{ClassCodeWebShell, "perl_pipe_exec"}
	}
	if shell && has(rtTransfer) && (sliceHasPrefixASCII(t, "curl ") || sliceHasPrefixASCII(t, "wget ")) &&
		(hasToken(t, "http://") || hasToken(t, "https://")) {
		return scalarProof{ClassCodeWebShell, "shell_transfer_pipe"}
	}
	if shell && has(rtClient) && has(rtDownload) || call && has(rtFromString) && (has(rtOutput) || has(rtIEX)) ||
		shell && has(rtPowerShell) && has(rtBypass) && has(rtIEX) {
		return scalarProof{ClassCodeWebShell, "powershell_stager"}
	}
	return scalarProof{}
}

func canMatchRuntimeScriptTokens(m *[4]uint64) bool {
	if maskHas(m, '_') || maskHas(m, '|') || maskHas(m, '$') || (m[0]&(1<<'\''|1<<'"')) != 0 {
		return true
	}
	if maskHas(m, '6') && maskHas(m, '4') {
		return true
	}
	if maskHas(m, '.') {
		// Every dotted runtime token requires at least one of:
		// e (.exec/.evaluate/eval./os.execute), c (.constructor/fromcharcode/webclient),
		// b (process.binding/buffer.from), s (os.system), k (kernel./pkgutil.), r (require).
		low1 := m[1] | ((m[1] & 0x07fffffe) << 32)
		const dotReq = (uint64(1) << ('e' - 64)) | (uint64(1) << ('c' - 64)) | (uint64(1) << ('b' - 64)) |
			(uint64(1) << ('s' - 64)) | (uint64(1) << ('k' - 64)) | (uint64(1) << ('r' - 64))
		if (low1 & dotReq) != 0 {
			return true
		}
	}
	if maskHas(m, ' ') {
		// Space-bearing non-dotted/non-quoted/non-$/non-| patterns:
		// "new function(", "from subprocess import popen", "print qx(", "powershell ... -ep bypass".
		if (maskLetter(m, 'f') && maskLetter(m, 'u') && maskLetter(m, 'n')) ||
			(maskLetter(m, 'p') && (maskLetter(m, 'o') || maskLetter(m, 'q'))) {
			return true
		}
	}
	// Undotted call tokens: "groovyshell(" or "loadstring()("
	if maskLetter(m, 'g') && maskLetter(m, 'y') && maskLetter(m, 'v') {
		return true
	}
	if maskLetter(m, 'l') && maskLetter(m, 'd') && maskLetter(m, 'g') && maskHas(m, ')') {
		return true
	}
	return false
}

func hasEmptyProcessRequestStub(after []byte) bool {
	idx := seekToken(after, "processrequest")
	if idx < 0 {
		return false
	}
	tail := trimLeftWS(after[idx+len("processrequest"):])
	if len(tail) < 4 || tail[0] != '(' {
		return false
	}
	tail = trimLeftWS(tail[1:])
	if len(tail) < 3 || tail[0] != ')' {
		return false
	}
	tail = trimLeftWS(tail[1:])
	if len(tail) < 2 || tail[0] != '{' {
		return false
	}
	tail = trimLeftWS(tail[1:])
	return len(tail) > 0 && tail[0] == '}'
}

func perlExecProof(raw []byte) bool {
	if findByte(raw, '$') < 0 || findByte(raw, ';') < 0 {
		return false
	}
	if hasToken(raw, "my $") && findByte(raw, '`') >= 0 {
		if b1 := findByte(raw, '`'); b1 >= 0 && findByte(raw[b1+1:], '`') > 0 {
			return true
		}
	}
	if (hasToken(raw, "my $") || hasToken(raw, "$argv[")) && hasWordToken(raw, "system($") {
		return true
	}
	return false
}

const (
	rtChild = iota
	rtBridge
	rtSpawn
	rtChildImport
	rtSpawnWord
	rtVM
	rtContext
	rtConstructor
	rtReturn
	rtProcess
	rtFunction
	rtBinding
	rtSync
	rtBuffer
	rtBase64
	rtFromCharCode
	rtGroovyCall
	rtGroovyEval
	rtEval
	rtThisEval
	rtExecute
	rtGroovy
	rtLoad
	rtChain
	rtOSCommand
	rtRequire
	rtKernel
	rtOpenPipe
	rtRead
	rtPython
	rtPopenImport
	rtPopen
	rtLoader
	rtOS
	rtImport
	rtSystem
	rtCompile
	rtCompileMode
	rtPerl
	rtOpen
	rtPipe
	rtMyVar
	rtTransfer
	rtClient
	rtDownload
	rtFromString
	rtOutput
	rtIEX
	rtPowerShell
	rtBypass
)

var runtimeTokens = newMiniMaskAC([]miniMaskACPat{
	{rtChild, "child_process"},
	{rtBridge, "ipcmain."}, {rtBridge, "contextbridge."},
	{rtSpawn, ".exec("}, {rtSpawn, ".execsync("}, {rtSpawn, ".spawn("}, {rtSpawn, ".spawnsync("},
	{rtChildImport, "require('child_process')"}, {rtChildImport, `require("child_process")`},
	{rtChildImport, "from 'child_process'"}, {rtChildImport, `from "child_process"`},
	{rtSpawnWord, "exec("}, {rtSpawnWord, "execsync("}, {rtSpawnWord, "spawn("},
	{rtSpawnWord, "spawnsync("}, {rtSpawnWord, "execfile("}, {rtSpawnWord, "execfilesync("},
	{rtVM, "require('vm')"}, {rtVM, "require(\"vm\")"},
	{rtContext, ".runinnewcontext("}, {rtContext, ".runinthiscontext("}, {rtContext, ".runincontext("},
	{rtConstructor, ".constructor.constructor("},
	{rtReturn, "return process"},
	{rtProcess, ".process"},
	{rtFunction, "new function("},
	{rtBinding, "process.binding("},
	{rtSync, "spawn_sync"},
	{rtBuffer, "eval(buffer.from("},
	{rtBase64, "base64"},
	{rtFromCharCode, "string.fromcharcode("},
	{rtGroovyCall, "groovyshell("},
	{rtGroovyEval, ".evaluate("}, {rtGroovyEval, ".parse("},
	{rtEval, "eval.me("}, {rtEval, "eval.x("}, {rtEval, "eval.xy("},
	{rtThisEval, "this.evaluate("},
	{rtExecute, ".execute()"},
	{rtGroovy, "groovyshell"},
	{rtLoad, "loadstring("},
	{rtChain, ")("},
	{rtOSCommand, "os.execute("},
	{rtRequire, "require(\"os\").execute("}, {rtRequire, "require('os').execute("},
	{rtKernel, "kernel.send(:system"}, {rtKernel, "kernel.system("}, {rtKernel, "kernel.exec("}, {rtKernel, "eval(base64.decode64("},
	{rtOpenPipe, "open(\"|"}, {rtOpenPipe, "open('|"},
	{rtRead, ".read"},
	{rtPython, "exec(base64.b64decode("}, {rtPython, "eval(base64.b64decode("}, {rtPython, "exec(\"import os"}, {rtPython, "exec('import os"},
	{rtPopenImport, "from subprocess import popen"},
	{rtPopen, "popen("},
	{rtLoader, "pkgutil.get_loader("},
	{rtOS, "'os'"},
	{rtImport, "import os"},
	{rtSystem, "os.system("},
	{rtCompile, "compile("},
	{rtCompileMode, `,"eval")`}, {rtCompileMode, `, "eval")`}, {rtCompileMode, `,'eval')`}, {rtCompileMode, `, 'eval')`},
	{rtCompileMode, `,"exec")`}, {rtCompileMode, `, "exec")`}, {rtCompileMode, `,'exec')`}, {rtCompileMode, `, 'exec')`},
	{rtPerl, "print qx("}, {rtPerl, "system($argv[0])"},
	{rtOpen, "open("},
	{rtPipe, "\"-|\""}, {rtPipe, "\"|"}, {rtPipe, "'|"},
	{rtMyVar, "my $"}, {rtMyVar, "$argv["},
	{rtTransfer, "| sh "}, {rtTransfer, "| bash "}, {rtTransfer, "|sh "}, {rtTransfer, "|bash "},
	{rtClient, "new-object net.webclient"},
	{rtDownload, "downloadstring"}, {rtDownload, "|iex"}, {rtDownload, "| iex"},
	{rtFromString, "frombase64string("},
	{rtOutput, "out-file"},
	{rtIEX, "iex"},
	{rtPowerShell, "powershell"},
	{rtBypass, "-ep bypass"},
})

func phpVarFuncProof(raw []byte) bool {
	for i := 0; i+6 < len(raw); i++ {
		if raw[i] != '$' {
			continue
		}
		if !isASCIIAlphaByte(raw[i+1]) && raw[i+1] != '_' {
			continue
		}
		j := i + 2
		for j < len(raw) && isIdentByteASCII(raw[j]) {
			j++
		}
		varName := raw[i:j]
		if eqFoldASCII(varName, "$_get") || eqFoldASCII(varName, "$_post") || eqFoldASCII(varName, "$_request") ||
			eqFoldASCII(varName, "$_cookie") || eqFoldASCII(varName, "$_server") || eqFoldASCII(varName, "$_files") ||
			eqFoldASCII(varName, "$globals") {
			i = j - 1
			continue
		}
		k := j
		for k < len(raw) && (raw[k] == ' ' || raw[k] == '\t') {
			k++
		}
		if k+1 >= len(raw) || raw[k] != '=' || raw[k+1] == '=' {
			continue
		}
		semiRel := findByte(raw[k+1:], ';')
		if semiRel <= 0 {
			continue
		}
		rhs := trimScalar(raw[k+1 : k+1+semiRel])
		afterSemi := raw[k+1+semiRel+1:]
		dynRHS := hasCompactPair(rhs, "'.", "'") || hasCompactPair(rhs, `".`, `"`) ||
			(hasToken(rhs, "chr(") && findByte(rhs, '.') >= 0) ||
			(findByte(rhs, '^') >= 0 && (findByte(rhs, '\'') >= 0 || findByte(rhs, '"') >= 0)) ||
			eqFoldASCII(rhs, "'system'") || eqFoldASCII(rhs, `"system"`) ||
			eqFoldASCII(rhs, "'exec'") || eqFoldASCII(rhs, `"exec"`) ||
			eqFoldASCII(rhs, "'passthru'") || eqFoldASCII(rhs, `"passthru"`)
		if dynRHS && hasVarCallAfter(afterSemi, varName) {
			return true
		}
	}
	return false
}

func hasVarCallAfter(b, varName []byte) bool {
	for i := 0; i+len(varName) < len(b); i++ {
		if b[i] != '$' || !eqFoldASCII(b[i:i+len(varName)], string(varName)) {
			continue
		}
		if i+len(varName) < len(b) && isIdentByteASCII(b[i+len(varName)]) {
			continue
		}
		k := i + len(varName)
		for k < len(b) && (b[k] == ' ' || b[k] == '\t') {
			k++
		}
		if k < len(b) && b[k] == '(' {
			return true
		}
	}
	return false
}
