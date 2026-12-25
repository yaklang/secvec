package secvec

// Typed values for synthesized responses and persisted state. An
// ordinary JSON payload or a reference to a session key is not enough.
func (p *browserCode) privilegedState(i, end int) bool {
	if !p.property(i, "JSON", "stringify") || p.kind(i+3) != '(' || int(p.t[i+3].match) != end-1 ||
		p.kind(i+4) != '{' || int(p.t[i+4].match) != end-2 {
		return false
	}
	privileged := false
	for k := i + 5; k < end-2; {
		if p.kind(k) != jsIdent && p.kind(k) != jsString || p.kind(k+1) != ':' {
			return false
		}
		a := k + 2
		z := p.end(a)
		if z != a+1 || p.kind(a) != jsString && p.kind(a) != jsNumber && !p.word(a, "true") && !p.word(a, "false") {
			return false
		}
		name, value := p.text(k), p.text(a)
		if eqFoldASCII(name, "role") || eqFoldASCII(name, "privilege") || eqFoldASCII(name, "accessLevel") {
			privileged = p.kind(a) == jsString && (eqFoldASCII(value, "admin") || eqFoldASCII(value, "administrator") || eqFoldASCII(value, "root") || eqFoldASCII(value, "superuser"))
		}
		if eqFoldASCII(name, "admin") || eqFoldASCII(name, "isAdmin") || eqFoldASCII(name, "isSuperuser") {
			privileged = p.word(a, "true")
		}
		if z < end-2 && p.kind(z) != ',' {
			return false
		}
		k = z + 1
	}
	return privileged
}

// A top-level response constructor at the precise write site. The
// cache key is local, and the receiver must be the same callback binding.
func (p *browserCode) storedResponse() bool {
	if !p.property(0, "caches", "open") || p.kind(3) != '(' || p.kind(4) != jsString || len(p.text(4)) == 0 || p.kind(5) != ')' {
		return false
	}
	arg, i, z := p.then(6)
	if arg < 0 || !p.sameName(arg, i) || p.kind(i+1) != '.' || !p.word(i+2, "put") ||
		p.kind(i+3) != '(' || int(p.t[i+3].match) != z-1 || !p.localPath(i+4) || p.kind(i+5) != ',' {
		return false
	}
	return p.word(i+6, "new") && p.word(i+7, "Response") && p.kind(i+8) == '(' && int(p.t[i+8].match) == z-2 && p.privilegedState(i+9, z-2)
}

func (p *browserCode) localPath(i int) bool {
	if p.kind(i) != jsString {
		return false
	}
	path := p.text(i)
	return len(path) > 1 && path[0] == '/' && path[1] != '/' && path[1] != '\\'
}

// The listener, path condition and response must all refer to the
// same fetch event. A cached response, an unconditional offline page
// and an image fallback are not evidence of route replacement.
func (p *browserCode) routeOverride() bool {
	if !p.property(0, "self", "addEventListener") || p.kind(3) != '(' || p.kind(4) != jsString || !eqFoldASCII(p.text(4), "fetch") ||
		p.kind(5) != ',' {
		return false
	}
	i := 6
	arg := i
	if p.kind(i) == '(' && p.kind(i+2) == ')' {
		arg++
		i += 2
	}
	if p.kind(arg) != jsIdent || p.kind(i+1) != jsArrow || p.kind(i+2) != '{' || !p.word(i+3, "if") || p.kind(i+4) != '(' {
		return false
	}
	block := int(p.t[i+2].match)
	k := i + 5
	if !p.sameName(arg, k) || p.kind(k+1) != '.' || !p.property(k+2, "request", "url") || p.kind(k+5) != '.' ||
		!(p.word(k+6, "includes") || p.word(k+6, "endsWith")) || p.kind(k+7) != '(' || !p.localPath(k+8) || p.kind(k+9) != ')' || p.kind(k+10) != ')' {
		return false
	}
	path := p.text(k + 8)
	if !sensitiveRoute(path) {
		return false
	}
	k += 11
	if p.kind(k) == '{' && int(p.t[k].match) == block-1 {
		k++
		block--
	}
	if !p.sameName(arg, k) || p.kind(k+1) != '.' || !p.word(k+2, "respondWith") || p.kind(k+3) != '(' ||
		!p.word(k+4, "new") || !p.word(k+5, "Response") || p.kind(k+6) != '(' || p.kind(k+7) != jsString ||
		p.kind(k+8) != ')' || p.kind(k+9) != ')' || !(k+10 == block || k+11 == block && p.kind(k+10) == ';') {
		return false
	}
	// Require paired markup, not a static status string.
	t, body, ok := readBrowserTag(trimScalar(p.text(k + 7)))
	if !ok || t.pendingTag || t.openValue || t.selfClosing {
		return false
	}
	text, close, ok := takeOperand(body, '<')
	return ok && len(text) > 0 && len(close) == len(t.name)+2 && close[0] == '/' && close[len(close)-1] == '>' && string(close[1:len(close)-1]) == string(t.name)
}

func sensitiveRoute(path []byte) bool {
	return len(path) >= 2 && path[0] == '/' && sensitiveRouteSegments(path[1:])
}

func sensitiveRouteSegments(path []byte) bool {
	for len(path) > 0 {
		part, rest, ok := takeOperand(path, '/')
		if eqFoldASCII(part, "admin") || eqFoldASCII(part, "login") || eqFoldASCII(part, "signin") || eqFoldASCII(part, "auth") || eqFoldASCII(part, "account") || eqFoldASCII(part, "oauth") || eqFoldASCII(part, "session") {
			return true
		}
		if !ok {
			break
		}
		path = rest
	}
	return false
}

func (p *browserCode) storageEffect() string {
	if !p.property(0, "localStorage", "setItem") && !p.property(0, "sessionStorage", "setItem") || p.kind(3) != '(' {
		return ""
	}
	z := int(p.t[3].match)
	keyEnd := p.end(4)
	if p.kind(keyEnd) != ',' {
		return ""
	}
	if p.input(4, keyEnd, -1) && p.privilegedState(keyEnd+1, z) {
		return "browser_dynamic_storage"
	}
	// Bind the key and the storage area across adjacent statements.
	if keyEnd != 5 || z != 7 || p.kind(4) != jsString || len(p.text(4)) == 0 || p.kind(6) != jsString || !browserAuthority(p.text(6)) || p.kind(z+1) != ';' {
		return ""
	}
	i := z + 2
	if !p.property(i, "history", "pushState") && !p.property(i, "history", "replaceState") || p.kind(i+3) != '(' {
		return ""
	}
	a := p.end(i + 4)
	if p.kind(a) != ',' {
		return ""
	}
	c := p.end(a + 1)
	if p.kind(c) != ',' {
		return ""
	}
	k := c + 1
	if !p.sameName(0, k) || p.kind(k+1) != '.' || !p.word(k+2, "getItem") || p.kind(k+3) != '(' ||
		p.kind(k+4) != jsString || string(p.text(k+4)) != string(p.text(4)) || p.kind(k+5) != ')' || int(p.t[i+3].match) != k+6 {
		return ""
	}
	return "browser_history_destination"
}
