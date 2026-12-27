package secvec

import "github.com/yaklang/secvec/internal/fieldplan"

// Only consider a capability within a closed interpolation. Reuse the
// token index for strings, selectors and matched parentheses. Quoted
// names by themselves cannot establish a member read or invocation.
func templateRuntime(expr []byte, doubleBrace bool) bool {
	return templateRuntimeKind(expr, doubleBrace, false)
}

func templateRuntimeKind(expr []byte, doubleBrace, converted bool) bool {
	if templateSpecialSyntax(expr, doubleBrace) {
		return true
	}
	p := browserCode{b: expr}
	if !p.lex() || p.n == 0 {
		return false
	}
	if (doubleBrace || converted) && p.n == 1 && (p.word(0, "config") || p.word(0, "settings") || p.word(0, "request") || p.word(0, "self") || p.word(0, "session") || (doubleBrace && p.kind(0) == '.')) {
		return true // Same roots as hardSSTIStandalone + standalone Go root context {{ . }}.
	}
	if !doubleBrace && p.n == 1 && p.word(0, "session") {
		return true
	}
	if p.templateRead() || p.processLaunch() {
		return true
	}
	return p.templateCall()
}

func templateStatementTag(expr []byte, converted bool) bool {
	p := browserCode{b: expr}
	if !p.lex() || p.n == 0 {
		return false
	}
	if p.n == 1 && (p.word(0, "debug") || converted && (p.word(0, "config") || p.word(0, "settings") || p.word(0, "self"))) {
		return true
	}
	if p.word(0, "import") && p.n >= 2 && p.kind(1) == jsIdent {
		// Distinguish Python/Mako module import (`{% import os %}`, `<% import os %>`) from Jinja2 macro `{% import 'forms.html' as forms %}`
		return true
	}
	if p.word(0, "from") && p.n >= 4 && p.kind(1) == jsIdent && p.word(2, "import") && p.kind(3) == jsIdent {
		return true
	}
	if p.word(0, "templatetag") && p.n == 2 && (p.word(1, "openblock") || p.word(1, "openvariable") || p.word(1, "closeblock") || p.word(1, "closevariable")) {
		return true
	}
	if p.n == 1 && p.word(0, "csrf_token") {
		return true
	}
	if p.n == 2 && p.word(0, "load") && p.kind(1) == jsIdent {
		return true
	}
	if p.n == 2 && (p.word(0, "now") || p.word(0, "extends")) && p.kind(1) == jsString {
		return true
	}
	if p.word(0, "include") && p.n == 2 && p.kind(1) == jsString {
		target := p.text(1)
		return sliceHasPrefixASCII(target, "/etc/") || sliceHasPrefixASCII(target, "/proc/") ||
			sliceHasPrefixASCII(target, "file://") || findByte(target, '.') < 0
	}
	return false
}

// templateSpecialSyntax handles non-JS template AST constructs inside closed delimiters
// (Handlebars subexpressions/helpers, OGNL static/context access, FreeMarker ?new/?eval/?interpret,
// Go text/template space-applied call/printf, Ruby ERB command invocation).
func templateSpecialSyntax(expr []byte, doubleBrace bool) bool {
	if len(expr) < 3 {
		return false
	}
	// Handlebars block helper / prototype lookup: {{#blockHelperMissing}}, {{lookup ... "constructor"}}, {{lookup this ...}}
	if doubleBrace {
		if sliceHasPrefixASCII(expr, "#blockHelperMissing") || sliceHasPrefixASCII(expr, "lookup this ") ||
			eqFoldASCII(expr, "log") || sliceHasPrefixASCII(expr, "log ") ||
			(sliceHasPrefixASCII(expr, "!--") && sliceHasSuffixASCII(expr, "--")) {
			return true
		}
		if findByte(expr, '(') >= 0 || sliceHasPrefixASCII(expr, "lookup ") || sliceHasPrefixASCII(expr, "#with ") {
			if hasToken(expr, "lookup") && (hasToken(expr, "\"constructor\"") || hasToken(expr, "'constructor'") || hasToken(expr, "\"__proto__\"") || hasToken(expr, "'__proto__'")) {
				return true
			}
		}
		// A named Go template inclusion is a rendering operation. Let the
		// regular token checks inspect its arguments for independent evidence.
		if sliceHasPrefixASCII(expr, "call .") && len(expr) > 6 && isASCIIAlphaByte(expr[6]) {
			return true
		}
		if sliceHasPrefixASCII(expr, "printf ") && findByte(expr, '"') > 0 {
			return true
		}
	} else {
		// Inside `${...}` / `#{...}`: leading quoted literal (`${ "123" }`, `${"a":1}`) or OGNL context variable (`${#rt}`)
		if (expr[0] == '"' || expr[0] == '\'') && findByte(expr, '.') < 0 {
			return true
		}
		if expr[0] == '#' && len(expr) >= 2 && isASCIIAlphaByte(expr[1]) && fieldplan.TokenUnit(expr[1:]).HasAny(fieldplan.UnitNativeName) {
			return true
		}
	}
	// OGNL static class access `@pkg.Class@MEMBER` or `#context['xwork.MethodAccessor...']` / `#request.getSession`
	if expr[0] == '@' || findByte(expr, '@') >= 0 {
		for i := 0; i+8 < len(expr); i++ {
			if expr[i] == '@' && isASCIIAlphaByte(expr[i+1]) {
				j := i + 2
				dots := 0
				for j < len(expr) && (isASCIIAlphaByte(expr[j]) || jsonDigit(expr[j]) || expr[j] == '.' || expr[j] == '_' || expr[j] == '$') {
					if expr[j] == '.' {
						dots++
					}
					j++
				}
				if dots >= 1 && j+1 < len(expr) && expr[j] == '@' && (isASCIIAlphaByte(expr[j+1]) || expr[j+1] == '_') {
					return true
				}
			}
		}
	}
	if findByte(expr, '#') >= 0 && (hasToken(expr, "MethodAccessor") || hasToken(expr, "_memberAccess") || hasToken(expr, "#request.getSession")) {
		return true
	}
	// FreeMarker built-ins `?new()`, `?eval`, `?interpret`
	if q := findByte(expr, '?'); q > 0 && q+4 <= len(expr) {
		tail := expr[q+1:]
		if sliceHasPrefixASCII(tail, "new(") || eqFoldASCII(tail, "eval") || eqFoldASCII(tail, "interpret") ||
			sliceHasPrefixASCII(tail, "eval(") || sliceHasPrefixASCII(tail, "interpret(") {
			return true
		}
	}
	// SpEL `T(pkg.Class)` with mixed-script Greek/Cyrillic homoglyphs (e.g. `T(jαvα.lαng.Runtιmε)`)
	if findByte(expr, '(') > 0 && (expr[0] == 'T' || hasToken(expr, "T(")) {
		for i := 0; i+8 < len(expr); i++ {
			if expr[i] == 'T' && expr[i+1] == '(' && (i == 0 || !isASCIIAlphaByte(expr[i-1])) {
				closeIdx := findByte(expr[i+2:], ')')
				if closeIdx >= 8 && closeIdx <= 64 {
					inner := expr[i+2 : i+2+closeIdx]
					dots, high := 0, 0
					for _, c := range inner {
						if c == '.' {
							dots++
						} else if c >= 0x80 {
							high++
						}
					}
					if dots >= 2 && high >= 2 {
						return true
					}
				}
			}
		}
	}
	// Ruby ERB space-applied shell helper: `run 'id'`
	if sliceHasPrefixASCII(expr, "run ") && len(expr) >= 7 {
		arg := trimScalar(expr[4:])
		if len(arg) >= 3 && (arg[0] == '\'' || arg[0] == '"') && arg[len(arg)-1] == arg[0] && explicitShellBody(arg[1:len(arg)-1]) {
			return true
		}
	}
	return false
}

func (p *browserCode) templateRead() bool {
	if p.n >= 3 && p.property(0, "pageContext", "request") {
		if p.n == 5 && p.kind(3) == '.' && (p.word(4, "contextPath") || p.word(4, "locale") || p.word(4, "requestURI") || p.word(4, "scheme") || p.word(4, "serverName")) {
			return false
		}
		return true
	}
	if p.n >= 3 && (p.property(0, "_self", "env") ||
		p.property(0, "pageContext", "servletContext") || p.property(0, "pageContext", "session")) {
		return true
	}
	if p.n >= 1 && p.word(0, "applicationScope") && (p.n == 1 || p.kind(1) == '.' || p.kind(1) == '[') {
		return true
	}
	if p.n == 2 && p.kind(0) == '.' && (p.word(1, "data_model") || p.word(1, "globals") || p.word(1, "main")) {
		return true
	}
	if p.n == 3 && (p.property(0, "request", "environ") || p.property(0, "request", "application") ||
		p.property(0, "request", "args") || p.property(0, "request", "cookies") || p.property(0, "request", "user") ||
		p.property(0, "process", "env") || p.property(0, "os", "environ") || p.property(0, "self", "class") ||
		(p.word(0, "param") && p.kind(1) == '.' && p.kind(2) == jsIdent)) {
		return true
	}
	if p.n == 3 && p.kind(0) == jsIdent && p.kind(1) == '.' && (p.word(2, "__class__") || p.word(2, "__globals__") || p.word(2, "__builtins__")) {
		return true
	}
	if !p.word(0, "config") && !p.word(0, "settings") {
		return false
	}
	switch {
	case p.kind(1) == '.' && p.kind(2) == jsIdent:
		if p.n == 5 && p.kind(3) == '(' && p.kind(4) == ')' && (p.word(2, "items") || p.word(2, "keys") || p.word(2, "values")) {
			return true
		}
		if p.n == 6 && p.word(2, "get") && p.kind(3) == '(' && p.kind(4) == jsString && p.kind(5) == ')' {
			return privateSetting(p.text(4))
		}
		return p.n == 3 && privateSetting(p.text(2))
	case p.n == 4 && p.kind(1) == '[' && p.kind(2) == jsString && p.kind(3) == ']':
		return privateSetting(p.text(2))
	}
	return false
}

// Classify the individual components of a setting name. In particular
// do not match a secret-sounding substring of a public display name.
func privateSetting(name []byte) bool {
	if len(name) == 0 || len(name) > 80 || !isASCIIAlphaByte(name[0]) || name[len(name)-1] == '_' {
		return false
	}
	sensitive := false
	for len(name) > 0 {
		part, tail, _ := takeOperand(name, '_')
		if len(part) == 0 {
			return false
		}
		for _, c := range part {
			if !isASCIIAlphaByte(c) && !jsonDigit(c) {
				return false
			}
		}
		if eqFoldASCII(part, "secret") || eqFoldASCII(part, "password") || eqFoldASCII(part, "credentials") || eqFoldASCII(part, "token") ||
			eqFoldASCII(part, "private") && eqFoldASCII(tail, "key") {
			sensitive = true
		}
		name = tail
	}
	return sensitive
}

// A dynamic constructor can also be a client-side expression. Require
// a returned server process and a read of its environment to disambiguate.
func (p *browserCode) templateProcessRead(i int) bool {
	if !p.property(i, "constructor", "constructor") || p.kind(i+3) != '(' || p.kind(i+4) != jsString ||
		p.kind(i+5) != ')' || p.kind(i+6) != '(' || p.kind(i+7) != ')' || p.kind(i+8) != '.' || !p.word(i+9, "env") {
		return false
	}
	body := browserCode{b: p.text(i + 4)}
	return body.lex() && body.word(0, "return") && body.word(1, "process") &&
		(body.n == 2 || body.n == 3 && body.kind(2) == ';')
}

// end is the last token of the receiver. Use only the immediately
// preceding selector or module load, never a name elsewhere in the code.
func (p *browserCode) moduleReceiver(end int, module, loader string) bool {
	if p.word(end, module) {
		return true
	}
	if p.kind(end-1) != jsString || !eqFoldASCII(p.text(end-1), module) {
		return false
	}
	return p.kind(end) == ']' && p.kind(end-2) == '[' && p.word(end-3, "__globals__") ||
		p.kind(end) == ')' && p.kind(end-2) == '(' && p.word(end-3, loader)
}

func (p *browserCode) runtimeReceiver(end int) bool {
	if p.kind(end) != ')' || p.kind(end-1) != '(' || !p.word(end-2, "getRuntime") || p.kind(end-3) != '.' {
		return false
	}
	if p.word(end-4, "Runtime") {
		return true
	}
	if p.kind(end-4) != ')' {
		return false
	}
	open := int(p.t[end-4].Mate)
	return p.word(open-1, "forName") && open+2 == end-4 && p.kind(open+1) == jsString && eqFoldASCII(p.text(open+1), "java.lang.Runtime") ||
		p.word(open-1, "T") && open+6 == end-4 && p.property(open+1, "java", "lang") && p.kind(open+4) == '.' && p.word(open+5, "Runtime")
}

func (p *browserCode) templateLauncher(i int) bool {
	if i == 0 {
		return p.word(i, "exec") || p.word(i, "system") || p.word(i, "popen")
	}
	if p.kind(i-1) != '.' {
		return false
	}
	if p.moduleReceiver(i-2, "os", "__import__") {
		return p.word(i, "system") || p.word(i, "popen") || p.word(i, "execute")
	}
	if p.word(i-2, "io") && p.word(i, "popen") || p.word(i-2, "kernel") && p.word(i, "system") {
		return true
	}
	if !p.word(i, "exec") && !p.word(i, "execSync") {
		return false
	}
	return p.moduleReceiver(i-2, "child_process", "require") || p.word(i, "exec") && p.runtimeReceiver(i-2)
}

func (p *browserCode) templateCall() bool {
	n := p.n
	if n == 1 && p.kind(0) == jsString && p.b[p.t[0].Start] == 0x60 {
		return explicitShellBody(p.text(0))
	}
	for i := 0; i < n; i++ {
		if p.kind(i) != jsIdent {
			continue
		}
		// Property reads inside literal strings are opaque to the lexer.
		if p.templateProcessRead(i) {
			return true
		}
		if p.kind(i+1) != '(' {
			continue
		}
		end := int(p.t[i+1].Mate)
		if p.word(i, "execute") && end == i+2 && p.kind(i-1) == '.' {
			arg := i - 2
			if p.kind(arg) == ']' && p.kind(arg-2) == '[' {
				arg--
			}
			if p.kind(arg) == jsString && explicitShellBody(p.text(arg)) {
				return true
			}
		}
		if end == i+3 && p.kind(i+2) == jsString && p.templateLauncher(i) && explicitShellBody(p.text(i+2)) {
			return true
		}
		// Java/Servlet/Velocity reflection & sensitive package instantiation inside template interpolation:
		// `new java.net.URL(...)`, `new java.io.FileInputStream(...)`, `new java.lang.ProcessBuilder(...)`,
		// `application.getRealPath(...)`, `request.getSession()`, `class.inspect(...)`, `beans.get(...)`
		// (Explicitly excludes benign value types such as `new java.util.Date()`).
		if i >= 5 && p.word(i-5, "new") && p.kind(i-3) == '.' && p.kind(i-2) == jsIdent && p.kind(i-1) == '.' {
			if (p.word(i-4, "java") && (p.word(i-2, "net") || p.word(i-2, "io") || p.word(i-2, "nio") ||
				(p.word(i-2, "lang") && (p.word(i, "ProcessBuilder") || p.word(i, "Runtime") || p.word(i, "String"))))) ||
				(p.word(i-4, "javax") && (p.word(i-2, "script") || p.word(i-2, "naming"))) {
				return true
			}
		}
		if n == 5 && i == 2 && p.kind(0) == jsString && p.kind(1) == '.' && p.word(2, "toString") && end == 4 {
			return true
		}
		if p.kind(i-1) == '.' && (p.word(i, "getRealPath") || p.word(i, "getSession") || p.word(i, "getServletContext") ||
			(p.word(i, "inspect") && p.word(i-2, "class")) ||
			(p.word(i, "get") && p.word(i-2, "beans") && end == i+3 && p.kind(i+2) == jsString)) {
			return true
		}
	}
	return false
}
