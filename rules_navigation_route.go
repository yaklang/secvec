package secvec

import "github.com/yaklang/minirehs/ragel"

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

func delegatedServiceOnly(tail []byte, t *ragel.ReferenceTail) bool {
	if t.Query < 0 || len(tail)-t.Query <= 6 {
		return false
	}
	end := len(tail)
	if t.QueryFragment >= 0 {
		end = t.QueryFragment
	}
	query := tail[t.Query+1 : end]
	var buf [maxProofBytes]byte
	for len(query) > 0 {
		pair, next, _ := takeOperand(query, '&')
		query = next
		key, value, _ := takeOperand(pair, '=')
		if len(value) == 0 {
			continue
		}
		if !routingKey(key) && !eqFoldASCII(key, "url") && !eqFoldASCII(key, "uri") &&
			!eqFoldASCII(key, "to") && !eqFoldASCII(key, "u") && !eqFoldASCII(key, "src") {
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
			return true
		}
	}
	return false
}

func delegatedNavigationView(origin, tail []byte, application, outerRelative bool) string {
	t := destinationSyntax.ReadTail(tail)
	return delegatedRoute(origin, tail, application, outerRelative, &t)
}

func delegatedRoute(origin, tail []byte, application, outerRelative bool, t *ragel.ReferenceTail) string {
	if t.Query < 0 || len(tail)-t.Query <= 6 || t.Fragment >= 0 && t.Fragment < t.Query {
		return ""
	}
	end := len(tail)
	if t.QueryFragment >= 0 && t.Terms[0]&1 == 0 {
		end = t.QueryFragment
	}
	query := tail[t.Query+1 : end]
	last, cut := t.LastSlash, t.Query
	if last >= 0 && last == cut-1 {
		last = t.PrevSlash
		cut--
	}
	path := tail[last+1 : cut]
	path = stripNavigationExt(path)
	dispatch := application || dispatchPathSegment(path) || eqFoldASCII(path, "proxy") || eqFoldASCII(path, "r") ||
		eqFoldASCII(path, "redir") || eqFoldASCII(path, "redirect-to") || eqFoldASCII(path, "301") ||
		eqFoldASCII(path, "302") || eqFoldASCII(path, "307")
	fetchSeg := dispatch || eqFoldASCII(path, "fetch") || eqFoldASCII(path, "img") || eqFoldASCII(path, "preview")
	shortBackslashRoute := !dispatch && len(path) >= 1 && len(path) <= 4
	login := eqFoldASCII(path, "login") || eqFoldASCII(path, "signin") || eqFoldASCII(path, "logout")
	collection := false
	external := false
	var buf [maxProofBytes]byte
	for len(query) > 0 {
		pair, next, separated := takeOperand(query, '&')
		collection = collection || separated && !fetchSeg
		query = next
		key, value, _ := takeOperand(pair, '=')
		if len(value) == 0 {
			continue
		}
		returnToSuffix := len(key) > 10 && (sliceHasSuffixASCII(key, "-return-to") || sliceHasSuffixASCII(key, "_return_to"))
		appKey := application && (eqFoldASCII(key, "scheme") || eqFoldASCII(key, "fallback") || eqFoldASCII(key, "fallback_url"))
		appRouteBypass := eqFoldASCII(path, "open") && (eqFoldASCII(key, "path") || eqFoldASCII(key, "route"))
		resourceKey := eqFoldASCII(key, "url") || eqFoldASCII(key, "uri") || eqFoldASCII(key, "to") || eqFoldASCII(key, "u") || eqFoldASCII(key, "src")
		if !routingKey(key) && !returnToSuffix && !appKey && !appRouteBypass && !((dispatch || fetchSeg || shortBackslashRoute) && resourceKey) {
			continue
		}
		if findByte(value, '%') >= 0 {
			n, _, all := decodePercentIntoMasked(value, buf[:])
			if !all {
				continue
			}
			value = buf[:n]
		}
		if appRouteBypass {
			if eqFoldASCII(value, "admin") || eqFoldASCII(value, "/admin") ||
				sliceHasPrefixASCII(value, "admin/") || sliceHasPrefixASCII(value, "/admin/") || hasToken(value, "..") {
				external = true
			}
			continue
		}
		if cr := findFirstAny3(value, '\r', '\n', 0); cr >= 8 {
			value = value[:cr]
		}
		sub := destinationSyntax.Read(value)
		if projectedEndpoint(value, fetchDestination, &sub) {
			return "delegated_service"
		}
		r, valid := projectNavigation(value, &sub, navigationDestination, false)
		if fetchSeg {
			if valid && !r.relative && sub.Tail.Query >= 0 && delegatedServiceOnly(r.tail, &sub.Tail) {
				return "delegated_service"
			}
		}
		if !dispatch && shortBackslashRoute {
			if value[0] == '\\' || (len(value) > 6 && isASCIIAlphaByte(value[0]) && value[1] == ':' && value[2] == '\\') {
				rem := value
				if rem[0] == '\\' {
					rem = rem[1:]
					if len(rem) > 0 && (rem[0] == '/' || rem[0] == '\\') {
						rem = rem[1:]
					}
				} else {
					rem = rem[3:]
				}
				h := navigationAuthorityPrefix(rem)
				if navigationHost(h) && (len(origin) == 0 || !sameNavigationDomain(origin, h)) {
					external = true
				}
			}
			continue
		}
		if !dispatch && fetchSeg && !routingKey(key) {
			continue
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

func hasEmbeddedHTTPURLInParam(query []byte, paramName string) bool {
	for len(query) > 0 {
		pair, next, _ := takeOperand(query, '&')
		query = next
		k, v, ok := takeOperand(pair, '=')
		if !ok || !eqFoldASCII(k, paramName) || len(v) < 10 {
			continue
		}
		var buf [maxProofBytes]byte
		if findByte(v, '%') >= 0 && len(v) <= len(buf) {
			if dec, ok2 := singlePercentDecodeUTF8(v, true, buf[:0]); ok2 {
				v = dec
			}
		}
		for _, pfx := range [...]string{"https://", "http://"} {
			if idx := seekToken(v, pfx); idx >= 0 {
				rest := v[idx+len(pfx):]
				end := len(rest)
				for i, c := range rest {
					if c <= ' ' || c == '/' || c == '?' || c == '#' || c == '"' || c == '\'' || c == '>' {
						end = i
						break
					}
				}
				if end >= 4 && navigationHost(rest[:end]) {
					return true
				}
			}
		}
	}
	return false
}

func validSingleLineMessagingURI(b []byte) bool {
	for _, c := range b {
		if c < ' ' || c == 127 || c == '<' || c == '>' || c == '"' || c == '\'' || c == 0x60 {
			return false
		}
	}
	return len(b) > 0
}

func telDialParamInjection(rest []byte) bool {
	if len(rest) < 6 || (rest[0] != '+' && !jsonDigit(rest[0])) {
		return false
	}
	semi := findByte(rest, ';')
	if semi < 3 {
		return false
	}
	for _, c := range rest[:semi] {
		if !jsonDigit(c) && c != '+' && c != '-' && c != '.' {
			return false
		}
	}
	params := rest[semi+1:]
	for len(params) > 0 {
		item, next, _ := takeOperand(params, ';')
		params = next
		k, v, ok := takeOperand(item, '=')
		if ok && len(v) > 0 && (eqFoldASCII(k, "ext") || eqFoldASCII(k, "postd") || eqFoldASCII(k, "isub")) {
			return true
		}
	}
	return false
}

func customSchemeAuthTokenHijack(auth, afterAuth []byte) bool {
	if !eqFoldASCII(auth, "auth") && !eqFoldASCII(auth, "oauth") && !eqFoldASCII(auth, "login") && !eqFoldASCII(auth, "callback") {
		return false
	}
	_, query, ok := takeOperand(afterAuth, '?')
	if !ok || len(query) < 4 {
		return false
	}
	query, _, _ = takeOperand(query, '#')
	for len(query) > 0 {
		pair, next, _ := takeOperand(query, '&')
		query = next
		k, _, hasEq := takeOperand(pair, '=')
		if hasEq && (eqFoldASCII(k, "token") || eqFoldASCII(k, "access_token") || eqFoldASCII(k, "id_token") ||
			eqFoldASCII(k, "code") || eqFoldASCII(k, "session") || eqFoldASCII(k, "jwt") || eqFoldASCII(k, "secret")) {
			return true
		}
	}
	return false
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
	if (eqFoldASCII(scheme, "sms") || eqFoldASCII(scheme, "mailto")) && validSingleLineMessagingURI(rest) {
		if _, q, hasQ := takeOperand(rest, '?'); hasQ && hasEmbeddedHTTPURLInParam(q, "body") {
			return "application_transfer"
		}
		return ""
	}
	if !validRouteToken(rest) {
		return ""
	}
	switch {
	case eqFoldASCII(scheme, "tel"):
		if telDialParamInjection(rest) {
			return "application_transfer"
		}
		return ""
	case eqFoldASCII(scheme, "whatsapp"):
		if operandStarts(rest, "//") {
			if _, q, hasQ := takeOperand(rest[2:], '?'); hasQ && hasEmbeddedHTTPURLInParam(q, "text") {
				return "application_transfer"
			}
		}
		return ""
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
	case insideDispatch && (eqFoldASCII(scheme, "chrome") || eqFoldASCII(scheme, "edge")):
		if operandStarts(rest, "//") && len(rest) > 4 {
			return "wrapped_authority"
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
			if customSchemeAuthTokenHijack(auth, after[len(auth):]) {
				return "application_transfer"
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
