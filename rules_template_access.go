package secvec

// Only consider a capability within a closed interpolation. Reuse the
// token index for strings, selectors and matched parentheses. Quoted
// names by themselves cannot establish a member read or invocation.
func templateRuntime(expr []byte, doubleBrace bool) bool {
	p := browserCode{b: expr}
	if !p.lex() || p.n == 0 {
		return false
	}
	if doubleBrace && p.n == 1 && (p.word(0, "config") || p.word(0, "settings") || p.word(0, "request") || p.word(0, "self")) {
		return true // Same roots as hardSSTIStandalone.
	}
	if p.templateRead() || p.processLaunch() {
		return true
	}
	return p.templateCall()
}

func (p *browserCode) templateRead() bool {
	if p.n == 3 && (p.property(0, "request", "environ") || p.property(0, "request", "application") ||
		p.property(0, "process", "env") || p.property(0, "os", "environ")) {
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
	open := int(p.t[end-4].match)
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
	if n == 1 && p.kind(0) == jsString && p.b[p.t[0].from] == 0x60 {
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
		end := int(p.t[i+1].match)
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
	}
	return false
}
