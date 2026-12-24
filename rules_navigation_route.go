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

func stripNavigationExt(path []byte) []byte {
	for _, ext := range [...]string{".php", ".jsp", ".asp", ".aspx", ".do", ".action", ".cgi", ".html", ".htm"} {
		if len(path) > len(ext) && sliceHasSuffixASCII(path, ext) {
			return path[:len(path)-len(ext)]
		}
	}
	return path
}

func dispatchPathSegment(path []byte) bool {
	path = stripNavigationExt(path)
	return routingKey(path) || eqFoldASCII(path, "go") || eqFoldASCII(path, "out") ||
		eqFoldASCII(path, "open") || eqFoldASCII(path, "jump") || eqFoldASCII(path, "webview")
}

// Recognize one embedded transfer, never the rest of a document. An
// ordinary link parameter is meaningful only for a dispatcher. A normal
// authorization response target needs an application's registered origins.
func delegatedNavigation(origin, tail []byte, application bool) string {
	return delegatedNavigationView(origin, tail, application, false)
}

func delegatedNavigationView(origin, tail []byte, application, outerRelative bool) string {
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
	path = stripNavigationExt(path)
	dispatch := application || dispatchPathSegment(path) || eqFoldASCII(path, "proxy") || eqFoldASCII(path, "r")
	login := eqFoldASCII(path, "login") || eqFoldASCII(path, "signin") || eqFoldASCII(path, "logout")
	collection := !dispatch && findByte(query, '&') >= 0
	external := false
	// Decoded targets are consumed synchronously. Reuse a single stack
	// buffer for all pairs in this route, including nested dispatches.
	var buf [maxProofBytes]byte
	for len(query) > 0 {
		pair, next, _ := takeOperand(query, '&')
		query = next
		key, value, _ := takeOperand(pair, '=')
		if len(value) == 0 {
			continue
		}
		returnToSuffix := len(key) > 10 && (sliceHasSuffixASCII(key, "-return-to") || sliceHasSuffixASCII(key, "_return_to"))
		appKey := application && (eqFoldASCII(key, "scheme") || eqFoldASCII(key, "fallback") || eqFoldASCII(key, "fallback_url"))
		if !routingKey(key) && !returnToSuffix && !appKey &&
			!(dispatch && (eqFoldASCII(key, "url") || eqFoldASCII(key, "uri") || eqFoldASCII(key, "to") || eqFoldASCII(key, "u"))) {
			continue
		}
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
		if navigationWrapperView(value, dispatch) != "" {
			external = true
			continue
		}
		if application && customSchemeTarget(value) {
			external = true
			continue
		}
		if appKey && eqFoldASCII(path, "open") && eqFoldASCII(key, "scheme") && plainSchemeToken(value) {
			external = true
			continue
		}
		if dispatch && value[0] == '\\' && (len(value) < 2 || value[1] != '\\') {
			rem := value[1:]
			if len(rem) > 0 && rem[0] == '/' {
				rem = rem[1:]
			}
			h := navigationAuthorityPrefix(rem)
			if navigationHost(h) && (len(origin) == 0 || !sameNavigationDomain(origin, h)) {
				external = true
				continue
			}
		}
		if dispatch && len(value) > 6 && isASCIIAlphaByte(value[0]) && value[1] == ':' && value[2] == '\\' {
			h := navigationAuthorityPrefix(value[3:])
			if navigationHost(h) && (len(origin) == 0 || !sameNavigationDomain(origin, h)) {
				external = true
				continue
			}
		}
		r, valid := readNavigation(value, navigationDestination)
		if !valid || len(origin) > 0 && sameNavigationDomain(origin, r.host) && !outerRelative {
			continue
		}
		if !application && !r.relative && !r.irregular && !r.userinfo &&
			(eqFoldASCII(key, "redirect_uri") || eqFoldASCII(key, "callback")) && !eqFoldASCII(path, "callback") {
			continue
		}
		external = true
	}
	if external {
		return "delegated_authority"
	}
	return ""
}

func customSchemeTarget(b []byte) bool {
	limit := len(b)
	if limit > 33 {
		limit = 33
	}
	scheme, rest, ok := takeOperand(b[:limit], ':')
	if !ok || len(scheme) < 2 || !isASCIIAlphaByte(scheme[0]) || !operandStarts(rest, "//") || len(rest) <= 2 {
		return false
	}
	for _, c := range scheme[1:] {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '+' && c != '-' && c != '.' {
			return false
		}
	}
	return validRouteToken(rest[2:])
}

func plainSchemeToken(b []byte) bool {
	if len(b) < 3 || len(b) > 24 || !isASCIIAlphaByte(b[0]) {
		return false
	}
	for _, c := range b[1:] {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) {
			return false
		}
	}
	return true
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
		if len(host) > 1 && host[len(host)-1] == '.' {
			host = host[:len(host)-1]
		}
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
	return navigationWrapperView(b, false)
}

func navigationWrapperView(b []byte, insideDispatch bool) string {
	if len(b) < 8 {
		return ""
	}
	limit := len(b)
	if limit > 33 {
		limit = 33
	}
	scheme, _, found := takeOperand(b[:limit], ':')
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
		if sliceHasPrefixASCII(rest, "intent://") {
			return "application_transfer"
		}
		view := rest
		var decBuf [maxProofBytes]byte
		if findByte(rest, '%') >= 0 {
			if dec, ok := singlePercentDecodeUTF8(rest, false, decBuf[:0]); ok {
				view = dec
			}
		}
		head, directives, has := takeOperand(view, '#')
		hasHost := operandStarts(head, "//") && navigationHost(navigationAuthorityPrefix(head[2:]))
		if has && intentTransfer(directives, insideDispatch && hasHost) {
			return "application_transfer"
		}
	case insideDispatch && eqFoldASCII(scheme, "file"):
		if operandStarts(rest, "///") && len(rest) > 4 {
			return "wrapped_authority"
		}
	case insideDispatch && eqFoldASCII(scheme, "content"):
		if operandStarts(rest, "//") && qualifiedName(navigationAuthorityPrefix(rest[2:])) {
			return "wrapped_authority"
		}
	case eqFoldASCII(scheme, "https"), eqFoldASCII(scheme, "http"), eqFoldASCII(scheme, "file"), eqFoldASCII(scheme, "ftp"),
		eqFoldASCII(scheme, "ws"), eqFoldASCII(scheme, "wss"), eqFoldASCII(scheme, "mailto"), eqFoldASCII(scheme, "tel"), eqFoldASCII(scheme, "sms"):
		return ""
	default:
		if operandStarts(rest, "//") && len(rest) > 2 && rest[2] != '/' && rest[2] != '?' {
			after := rest[2:]
			auth := navigationAuthorityPrefix(after)
			if at := findLastByte(auth, '@'); at > 0 && navigationHost(auth[:at]) && navigationHost(auth[at+1:]) {
				return "authority_userinfo"
			}
			return delegatedNavigation(nil, after, true)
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

func intentTransfer(b []byte, delegatedHost bool) bool {
	start, items, ok := takeOperand(b, ';')
	if !ok || !eqFoldASCII(start, "intent") {
		return false
	}
	target, transfer := false, false
	webScheme, viewAction, launcherCat, hexFlags := false, false, false, false
	for len(items) > 0 {
		item, rest, more := takeOperand(items, ';')
		if !more {
			if delegatedHost && webScheme || webScheme && viewAction || launcherCat && hexFlags && transfer {
				target = true
			}
			return eqFoldASCII(item, "end") && target && transfer
		}
		items = rest
		k, v, found := takeOperand(item, '=')
		if !found || len(v) == 0 {
			return false
		}
		switch {
		case string(k) == "scheme":
			transfer = true
			webScheme = webScheme || eqFoldASCII(v, "http") || eqFoldASCII(v, "https")
		case string(k) == "action":
			transfer = true
			viewAction = viewAction || sliceHasPrefixASCII(v, "android.intent.action.")
		case string(k) == "S.browser_fallback_url" || string(k) == "data":
			transfer = true
			val := v
			var buf [maxProofBytes]byte
			if findByte(v, '%') >= 0 {
				if dec, ok := singlePercentDecodeUTF8(v, false, buf[:0]); ok {
					val = dec
				}
			}
			if _, ok := readNavigation(val, navigationDestination); ok {
				target = true
			}
		case string(k) == "component" || string(k) == "cmp":
			pkg, cls, has := takeOperand(v, '/')
			if has && qualifiedName(pkg) && len(cls) > 1 {
				target, transfer = true, true
			}
		case string(k) == "package":
			target = target || qualifiedName(v)
		case eqFoldASCII(k, "s.extra_headers"):
			target, transfer = true, true
		case string(k) == "category":
			launcherCat = launcherCat || sliceHasPrefixASCII(v, "android.intent.category.")
		case string(k) == "flags":
			hexFlags = hexFlags || sliceHasPrefixASCII(v, "0x")
		}
	}
	return false
}
