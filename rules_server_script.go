package secvec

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
	n := len(needle)
	if n == 0 || len(b) < n {
		return -1
	}
	c0 := needle[0]
	limit := len(b) - n
	for i := 0; i <= limit; i++ {
		if asciiLowerLUT[b[i]] != c0 {
			continue
		}
		match := true
		for j := 1; j < n; j++ {
			if asciiLowerLUT[b[i+j]] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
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
	if len(raw) < 6 || len(raw) > maxProofBytes || hasFenceMarkers(raw) {
		return scalarProof{}
	}
	t := trimLeftWS(raw)
	if sliceHasPrefixASCII(t, "rule ") || sliceHasPrefixASCII(t, "alert tcp ") ||
		sliceHasPrefixASCII(t, "# snort ") || sliceHasPrefixASCII(t, "# threat intelligence ") {
		return scalarProof{}
	}

	// 1. Classic ASP, ASP.NET ASHX/ASMX/Assembly directives, and JSP scriptlets (<% ... %>)
	if seekToken(raw, "<%") >= 0 {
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
	if hasToken(raw, "${pagecontext.request.") &&
		(hasToken(raw, "getparameter") || hasToken(raw, "parametervalues") || hasToken(raw, "getheader")) {
		return scalarProof{ClassCodeWebShell, "jsp_el_request_sink"}
	}

	// PHP tag enclosing backtick OS command execution (e.g. <?= `...`; ?> or <?php `...`; ?>)
	if (hasToken(raw, "<?php") || hasToken(raw, "<?=")) && hasToken(raw, "?>") && findByte(raw, '`') >= 0 {
		if b1 := findByte(raw, '`'); b1 >= 0 {
			if b2 := findByte(raw[b1+1:], '`'); b2 > 0 && b2 <= 128 {
				return scalarProof{ClassCodeWebShell, "php_backtick_exec"}
			}
		}
	}

	// Ruby string-interpolated backtick command (`#{...}` or "...#{`...`}...")
	if findByte(raw, '`') >= 0 && hasToken(raw, "#{") && len(raw) <= 512 {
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
	if findByte(raw, '$') >= 0 || hasToken(raw, `\x`) {
		for _, sg := range [...]string{"$_get[", "$_post[", "$_request[", "$_cookie["} {
			if p := seekToken(raw, sg); p >= 0 {
				if rb := findByte(raw[p+len(sg):], ']'); rb >= 0 {
					tail := trimLeftWS(raw[p+len(sg)+rb+1:])
					if len(tail) > 0 && tail[0] == '(' {
						return scalarProof{ClassCodeWebShell, "php_superglobal_call"}
					}
				}
			}
		}
		if b1 := findByte(raw, '`'); b1 >= 0 {
			if b2 := findByte(raw[b1+1:], '`'); b2 > 0 {
				bt := raw[b1+1 : b1+1+b2]
				if hasToken(bt, "$_get") || hasToken(bt, "$_post") || hasToken(bt, "$_request") ||
					hasToken(bt, "$_cookie") || hasToken(bt, "$argv[") || hasToken(bt, "#{") {
					return scalarProof{ClassCodeWebShell, "backtick_input_exec"}
				}
			}
		}
		if (sliceHasPrefixASCII(raw, "gif89a") || sliceHasPrefixASCII(raw, "gif87a")) && hasToken(raw, "<?") &&
			(hasToken(raw, "$_get") || hasToken(raw, "$_post") || hasToken(raw, "$_request") || hasToken(raw, "$_cookie")) {
			return scalarProof{ClassCodeWebShell, "gif_php_polyglot"}
		}
		if p := seekToken(raw, "${"); p >= 0 {
			if rb := findByte(raw[p+2:], '}'); rb > 0 {
				expr := raw[p+2 : p+2+rb]
				tail := trimLeftWS(raw[p+2+rb+1:])
				if len(tail) > 0 && tail[0] == '(' && (findByte(expr, '.') >= 0 || hasToken(expr, "$_") || hasToken(expr, `\x`)) {
					return scalarProof{ClassCodeWebShell, "php_braced_dynamic_call"}
				}
			}
		}
		if (hasToken(raw, `("\x`) || hasToken(raw, `('\x`)) && (hasToken(raw, `)("`) || hasToken(raw, `)('`)) {
			return scalarProof{ClassCodeWebShell, "php_hex_dynamic_call"}
		}
		if phpVarFuncProof(raw) {
			return scalarProof{ClassCodeWebShell, "php_dynamic_varfunc"}
		}
	}

	// 3. Bounded (<= 512B) unfenced Node/VM, Groovy, Lua, Ruby, Python, Perl, PowerShell webshells
	if len(raw) <= 512 {
		if hasToken(raw, "child_process") && !hasToken(raw, "ipcmain.") && !hasToken(raw, "contextbridge.") &&
			(hasToken(raw, ".exec(") || hasToken(raw, ".execsync(") || hasToken(raw, ".spawn(") || hasToken(raw, ".spawnsync(") ||
				((hasToken(raw, "require('child_process')") || hasToken(raw, `require("child_process")`) ||
					hasToken(raw, "from 'child_process'") || hasToken(raw, `from "child_process"`)) &&
					(hasWordToken(raw, "exec(") || hasWordToken(raw, "execsync(") || hasWordToken(raw, "spawn(") ||
						hasWordToken(raw, "spawnsync(") || hasWordToken(raw, "execfile(") || hasWordToken(raw, "execfilesync(")))) {
			return scalarProof{ClassCodeWebShell, "node_child_process"}
		}
		if (hasToken(raw, "require('vm')") || hasToken(raw, `require("vm")`)) &&
			(hasToken(raw, ".runinnewcontext(") || hasToken(raw, ".runinthiscontext(") || hasToken(raw, ".runincontext(")) {
			return scalarProof{ClassCodeWebShell, "node_vm_eval"}
		}
		if hasToken(raw, ".constructor.constructor(") && (hasToken(raw, "return process") || hasToken(raw, ".process")) {
			return scalarProof{ClassCodeWebShell, "node_constructor_escape"}
		}
		if hasToken(raw, "new function(") && (hasToken(raw, "return process") || hasToken(raw, "child_process")) {
			return scalarProof{ClassCodeWebShell, "node_function_process"}
		}
		if hasToken(raw, "process.binding(") && hasToken(raw, "spawn_sync") {
			return scalarProof{ClassCodeWebShell, "node_process_binding"}
		}
		if (hasToken(raw, "eval(buffer.from(") && hasToken(raw, "base64")) ||
			(hasWordToken(raw, "eval(") && hasToken(raw, "string.fromcharcode(")) {
			return scalarProof{ClassCodeWebShell, "node_eval_obfuscated"}
		}
		if hasToken(raw, "groovyshell(") && (hasToken(raw, ".evaluate(") || hasToken(raw, ".parse(")) {
			return scalarProof{ClassCodeWebShell, "groovy_shell_eval"}
		}
		if hasWordToken(raw, "eval.me(") || hasWordToken(raw, "eval.x(") || hasWordToken(raw, "eval.xy(") ||
			(hasWordToken(raw, "this.evaluate(") && (findByte(raw, '"') >= 0 || findByte(raw, '\'') >= 0)) {
			return scalarProof{ClassCodeWebShell, "groovy_eval_me"}
		}
		if hasToken(raw, ".execute()") && ((len(t) > 0 && (t[0] == '"' || t[0] == '\'')) || hasToken(raw, "groovyshell")) {
			return scalarProof{ClassCodeWebShell, "groovy_string_execute"}
		}
		if hasWordToken(raw, "loadstring(") && hasToken(raw, ")(") {
			return scalarProof{ClassCodeWebShell, "lua_loadstring_exec"}
		}
		if hasWordToken(raw, "os.execute(") || hasToken(raw, `require("os").execute(`) || hasToken(raw, "require('os').execute(") {
			return scalarProof{ClassCodeWebShell, "lua_os_execute"}
		}
		if hasToken(raw, "kernel.send(:system") || hasToken(raw, "kernel.system(") ||
			hasToken(raw, "kernel.exec(") || hasToken(raw, "eval(base64.decode64(") {
			return scalarProof{ClassCodeWebShell, "ruby_kernel_eval"}
		}
		if (hasToken(raw, `open("|`) || hasToken(raw, "open('|")) && hasToken(raw, ".read") {
			return scalarProof{ClassCodeWebShell, "ruby_pipe_open"}
		}
		if hasToken(raw, "exec(base64.b64decode(") || hasToken(raw, "eval(base64.b64decode(") ||
			(hasToken(raw, "from subprocess import popen") && hasToken(raw, "popen(")) ||
			(hasToken(raw, "pkgutil.get_loader(") && hasToken(raw, "'os'")) ||
			(hasToken(raw, "import os") && hasToken(raw, "os.system(")) ||
			hasToken(raw, `exec("import os`) || hasToken(raw, "exec('import os") ||
			(hasWordToken(raw, "compile(") &&
				(hasToken(raw, `,"eval")`) || hasToken(raw, `, "eval")`) || hasToken(raw, `,'eval')`) || hasToken(raw, `, 'eval')`) ||
					hasToken(raw, `,"exec")`) || hasToken(raw, `, "exec")`) || hasToken(raw, `,'exec')`) || hasToken(raw, `, 'exec')`))) {
			return scalarProof{ClassCodeWebShell, "python_eval_shell"}
		}
		if (hasWordToken(raw, "open(") && (hasToken(raw, `"-|"`) || hasToken(raw, `"|`) || hasToken(raw, `'|`)) && findByte(raw, ';') >= 0) ||
			hasToken(raw, "print qx(") || hasToken(raw, "system($argv[0])") || perlExecProof(raw) {
			return scalarProof{ClassCodeWebShell, "perl_pipe_exec"}
		}
		if (sliceHasPrefixASCII(t, "curl ") || sliceHasPrefixASCII(t, "wget ")) &&
			(hasToken(t, "http://") || hasToken(t, "https://")) &&
			(hasToken(t, "| sh ") || hasToken(t, "| bash ") || hasToken(t, "|sh ") || hasToken(t, "|bash ")) {
			return scalarProof{ClassCodeWebShell, "shell_transfer_pipe"}
		}
		if (hasToken(raw, "new-object net.webclient") && (hasToken(raw, "downloadstring") || hasToken(raw, "|iex") || hasToken(raw, "| iex"))) ||
			(hasToken(raw, "frombase64string(") && (hasToken(raw, "out-file") || hasToken(raw, "iex"))) ||
			(hasToken(raw, "powershell") && hasToken(raw, "-ep bypass") && hasToken(raw, "iex")) {
			return scalarProof{ClassCodeWebShell, "powershell_stager"}
		}
	}
	return scalarProof{}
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
