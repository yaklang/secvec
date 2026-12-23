package secvec

// Match the purpose of a target parameter, independently of key style.
// Resource names (url, href, link) alone are not navigation directives.
func routingKey(key []byte) bool {
	var name [32]byte
	if len(key) < 2 || len(key) > len(name) {
		return false
	}
	for i, c := range key {
		name[i] = asciiLowerLUT[c]
	}
	base := name[:len(key)]
	suffix := false
	if len(base) > 3 && (sliceHasSuffixASCII(base, "url") || sliceHasSuffixASCII(base, "uri")) {
		base = base[:len(base)-3]
		suffix = true
	} else if len(base) > 2 && sliceHasSuffixASCII(base, "to") && string(base) != "goto" {
		base = base[:len(base)-2]
		suffix = true
	}
	if suffix && len(base) > 0 && (base[len(base)-1] == '-' || base[len(base)-1] == '_') {
		base = base[:len(base)-1]
	}
	switch string(base) {
	case "next", "redirect", "callback", "return", "continue", "goto", "dest", "destination", "forward", "back":
		return true
	case "target":
		return !suffix
	case "success", "failure", "cancel", "fallback":
		return suffix
	}
	return false
}

// Recognize one embedded transfer, never the rest of a document. An
// ordinary link parameter is meaningful only for a dispatcher. A normal
// authorization response target needs an application's registered origins.
func delegatedNavigation(origin, tail []byte, application bool) string {
	path, query, ok := takeOperand(tail, '?')
	if !ok || len(query) < 6 || findByte(path, '#') >= 0 {
		return ""
	}
	query, _, _ = takeOperand(query, '#')
	if len(path) > 0 && path[len(path)-1] == '/' {
		path = path[:len(path)-1]
	}
	if i := findLastByte(path, '/'); i >= 0 {
		path = path[i+1:]
	}
	dispatch := application || routingKey(path) || eqFoldASCII(path, "go") || eqFoldASCII(path, "out") || eqFoldASCII(path, "open") || eqFoldASCII(path, "jump") || eqFoldASCII(path, "webview")
	// A nested link inside an unrelated parameter collection is often
	// analytics or an authentication flow. Require a dispatcher or a
	// single, unambiguous navigation instruction.
	login := eqFoldASCII(path, "login") || eqFoldASCII(path, "signin") || eqFoldASCII(path, "logout")
	collection := !dispatch && findByte(query, '&') >= 0
	external := false
	for len(query) > 0 {
		pair, next, _ := takeOperand(query, '&')
		query = next
		key, value, _ := takeOperand(pair, '=')
		if len(value) == 0 {
			continue
		}
		if !routingKey(key) && !(dispatch && (eqFoldASCII(key, "url") || eqFoldASCII(key, "uri") || eqFoldASCII(key, "to") || eqFoldASCII(key, "u"))) {
			continue
		}
		var buf [maxProofBytes]byte
		if findByte(value, '%') >= 0 {
			n, _, all := decodePercentIntoMasked(value, buf[:])
			if !all {
				continue
			}
			value = buf[:n]
		}
		if internalEndpoint(value, fetchDestination) {
			return "delegated_service"
		}
		explicit := eqFoldASCII(key, "redirect") || eqFoldASCII(key, "forward") || eqFoldASCII(key, "goto")
		if collection || !dispatch && !explicit && ((!login && len(path) != 0) || eqFoldASCII(key, "target")) {
			continue
		}
		r, valid := readNavigation(value, navigationDestination)
		if !valid || len(origin) > 0 && sameNavigationDomain(origin, r.host) {
			continue
		}
		if !application && !r.relative && !r.irregular && !r.userinfo && (eqFoldASCII(key, "redirect_uri") || eqFoldASCII(key, "callback")) {
			continue
		}
		external = true
	}
	if external {
		return "delegated_authority"
	}
	return ""
}

// A shared DNS namespace alone does not establish an external transfer.
// This is a weak signal, never a trust decision. Preserve IP literals,
// and don't treat two-label country-code namespaces as site names.
func sameNavigationDomain(a, b []byte) bool {
	if asciiEqualFoldHost(a, b) {
		return true
	}
	suffix := func(authority []byte) []byte {
		if len(authority) == 0 || authority[0] == '[' {
			return authority
		}
		host, _, _ := takeOperand(authority, ':')
		i := findLastByte(host, '.')
		if i <= 0 || jsonDigit(host[len(host)-1]) {
			return host
		}
		j := findLastByte(host[:i], '.')
		if len(host)-i == 3 && i-j <= 4 && j > 0 {
			j = findLastByte(host[:j], '.')
		}
		return host[j+1:]
	}
	return asciiEqualFoldHost(suffix(a), suffix(b))
}

// Only accept complete browser wrappers, application links or intent
// records. A string containing one of the names is not a dispatch.
func navigationWrapper(b []byte) string {
	if len(b) < 8 {
		return ""
	}
	scheme, _, found := takeOperand(b[:min(len(b), 33)], ':')
	if !found || len(scheme) < 2 || !isASCIIAlphaByte(scheme[0]) {
		return ""
	}
	for _, c := range scheme[1:] {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '+' && c != '-' && c != '.' {
			return ""
		}
	}
	rest := b[len(scheme)+1:]
	if !validRouteToken(rest) {
		return ""
	}
	switch {
	case eqFoldASCII(scheme, "view-source"), eqFoldASCII(scheme, "feed"):
		if r, ok := readNavigation(rest, navigationDestination); ok && !r.relative {
			return "wrapped_authority"
		}
	case eqFoldASCII(scheme, "intent"):
		_, directives, has := takeOperand(rest, '#')
		if has && intentTransfer(directives) {
			return "application_transfer"
		}
	case eqFoldASCII(scheme, "https"), eqFoldASCII(scheme, "http"), eqFoldASCII(scheme, "file"), eqFoldASCII(scheme, "ftp"):
		return ""
	default:
		if operandStarts(rest, "//") && len(rest) > 2 && rest[2] != '/' && rest[2] != '?' {
			return delegatedNavigation(nil, rest[2:], true)
		}
	}
	return ""
}

func validRouteToken(b []byte) bool {
	for _, c := range b {
		if c <= ' ' || c == 127 || c == '<' || c == '>' || c == '"' || c == '\'' || c == 0x60 {
			return false
		}
	}
	return len(b) > 0
}

func intentTransfer(b []byte) bool {
	start, items, ok := takeOperand(b, ';')
	if !ok || !eqFoldASCII(start, "intent") {
		return false
	}
	target, transfer := false, false
	for len(items) > 0 {
		item, rest, more := takeOperand(items, ';')
		if !more {
			return eqFoldASCII(item, "end") && target && transfer
		}
		items = rest
		k, v, found := takeOperand(item, '=')
		if !found || len(v) == 0 {
			return false
		}
		switch string(k) {
		case "scheme", "action", "S.browser_fallback_url", "data":
			transfer = true
		case "component", "cmp":
			pkg, cls, has := takeOperand(v, '/')
			if has && qualifiedName(pkg) && len(cls) > 1 {
				target, transfer = true, true
			}
		case "package":
			target = target || qualifiedName(v)
		}
	}
	return false
}
