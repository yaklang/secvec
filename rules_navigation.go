package secvec

import "unicode/utf8"

// Preserve the spelling of the scheme and its delimiters. A plain
// absolute link is data. A changed authority requires a complete host
// and cannot be inferred from a slash, a query suffix or a mention.
type navigationRef struct {
	host, tail                             []byte
	slashes                                uint8
	relative, irregular, userinfo, leading bool
}

func readNavigation(b []byte, use destinationUse) (navigationRef, bool) {
	return readNavigationView(b, use, false)
}

func readNavigationView(b []byte, use destinationUse, folded bool) (r navigationRef, ok bool) {
	hadSpace := false
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\t' || b[0] == '\r' || b[0] == '\n') {
		r.leading = r.leading || b[0] != ' '
		hadSpace = hadSpace || b[0] == ' '
		b = b[1:]
	}
	if len(b) < 5 {
		return r, false
	}
	if hadSpace && operandStarts(b, "//") {
		r.leading = true
	}
	r.relative = true
	if b[0]|32 == 'h' {
		r.relative = false
		var token [5]byte
		n := 0
		hasUpper := false
		for len(b) > 0 && b[0] != ':' {
			c := b[0]
			b = b[1:]
			if c == '\t' || c == '\r' || c == '\n' || c == ' ' {
				r.irregular = true
				continue
			}
			if n == len(token) || !isASCIIAlphaByte(c) {
				return r, false
			}
			if c >= 'A' && c <= 'Z' {
				hasUpper = true
			}
			token[n] = asciiLowerLUT[c]
			n++
		}
		if len(b) == 0 || string(token[:n]) != "http" && string(token[:n]) != "https" {
			return r, false
		}
		r.irregular = r.irregular || hasUpper
		b = b[1:]
		if len(b) > 5 && isASCIIAlphaByte(b[0]) && operandStarts(b[1:], "//") {
			r.irregular = true
			b = b[1:]
		}
	}
	n := 0
	for len(b) > 0 && n <= 12 {
		if b[0] == '/' || b[0] == '\\' {
			r.irregular = r.irregular || b[0] == '\\'
			b = b[1:]
		} else if b[0] >= 128 {
			c, w := utf8.DecodeRune(b)
			if c != '／' && c != '＼' && c != '∕' && c != '⁄' && c != '⧸' {
				break
			}
			b = b[w:]
			r.irregular = true
		} else if n > 0 && (b[0] == '\t' || b[0] == '\r' || b[0] == '\n') {
			b = b[1:]
			r.irregular = true
			continue
		} else {
			break
		}
		n++
	}
	if n > 12 || r.relative && n < 2 || len(b) < 4 {
		return r, false
	}
	r.slashes = uint8(n)
	end := len(b)
	for i, c := range b {
		if c <= ' ' || c == 127 || c == '<' || c == '>' || c == '"' || c == '\'' || c == 0x60 || c == '{' || c == '}' || c == '|' {
			return r, false
		}
		if end == len(b) && (c == '/' || c == '?' || c == '#' || c == '\\') {
			end = i
		}
	}
	auth := b[:end]
	r.tail = b[end:]
	if n == 0 && !r.relative && len(auth) > 4 && auth[0] == '.' && navigationHost(auth[1:]) {
		r.irregular = true
		r.host = auth[1:]
		return r, true
	}
	if end < 3 || end > 384 {
		return r, false
	}
	// Scheme-relative path references in ordinary analytics fields are
	// not proof of an authority unless a target slot gives them that role.
	if n == 0 && !r.irregular && !r.leading && use == incidentalDestination && len(r.tail) != 0 {
		return r, false
	}
	r.irregular = r.irregular || n != 2 && (!r.relative || use != incidentalDestination || len(r.tail) > 1 || n >= 4 && len(r.tail) == 1)
	if at := findLastByte(auth, '@'); at >= 0 {
		u := auth[:at]
		r.userinfo = at > 0 && (qualifiedName(u) || navigationHost(u) || folded && simpleUserinfo(u))
		if !r.userinfo {
			return r, false
		}
		auth = auth[at+1:]
	}
	if !navigationHostView(auth, folded) {
		return r, false
	}
	r.host = auth
	return r, true
}

func simpleUserinfo(u []byte) bool {
	if len(u) == 0 || len(u) > 64 {
		return false
	}
	for _, c := range u {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '.' && c != '_' && c != '-' && c != ':' {
			return false
		}
	}
	return true
}

func navigationHost(auth []byte) bool {
	return navigationHostView(auth, false)
}

func navigationHostView(auth []byte, allowTrailingDot bool) bool {
	if len(auth) < 3 {
		return false
	}
	if auth[0] == '[' {
		port := findByte(auth, ']')
		if port < 2 {
			return false
		}
		return parseTrustIPToken(auth, false, false).valid
	}
	host, port, has := takeOperand(auth, ':')
	if has && !connectionPort(port) {
		return false
	}
	if allowTrailingDot && len(host) > 4 && host[len(host)-1] == '.' && host[len(host)-2] != '.' {
		host = host[:len(host)-1]
	}
	if !qualifiedName(host) {
		return false
	}
	i := findLastByte(host, '.')
	if len(host)-i < 3 {
		return parseTrustIPToken(auth, false, false).valid
	}
	for _, c := range host[i+1:] {
		if !isASCIIAlphaByte(c) {
			return parseTrustIPToken(auth, false, false).valid
		}
	}
	return true
}

func navigationAuthorityPrefix(b []byte) []byte {
	for i, c := range b {
		if c == '/' || c == '\\' || c == '?' || c == '#' {
			return b[:i]
		}
	}
	return b
}

func navigationEdge(b []byte, use destinationUse, origin []byte) string {
	if operandStarts(b, "\xe3\x80\x82\xe3\x80\x82") {
		rem := b[6:]
		if len(rem) > 0 && rem[0] == '/' {
			rem = rem[1:]
		}
		if validRouteToken(rem) && navigationHost(navigationAuthorityPrefix(rem)) {
			return "scheme_boundary"
		}
	}
	if len(b) > 8 && b[0] == '/' && b[1] != '/' {
		if path, _, hasQ := takeOperand(b, '?'); hasQ {
			if findByte(path[1:], '/') < 0 {
				seg := stripNavigationExt(path[1:])
				if eqFoldASCII(seg, "redirect") || eqFoldASCII(seg, "go") || eqFoldASCII(seg, "out") ||
					eqFoldASCII(seg, "open") || eqFoldASCII(seg, "jump") || eqFoldASCII(seg, "r") {
					if edge := delegatedNavigationView(origin, b, false, false); edge != "" {
						return edge
					}
				}
			}
		} else if sub, target, hasSlash := takeOperand(b[1:], '/'); hasSlash &&
			(eqFoldASCII(sub, "go") || eqFoldASCII(sub, "out") || eqFoldASCII(sub, "redirect")) {
			if rSub, valid := readNavigation(target, navigationDestination); valid && !rSub.relative &&
				(len(origin) == 0 || !sameNavigationDomain(origin, rSub.host)) {
				return "delegated_authority"
			}
		}
	}
	r, ok := readNavigation(b, use)
	if !ok {
		return navigationWrapper(b)
	}
	if r.userinfo {
		return "authority_userinfo"
	}
	if !r.relative && operandStarts(r.tail, "//") && !operandStarts(r.tail, "///") {
		h2 := navigationAuthorityPrefix(r.tail[2:])
		if navigationHost(h2) && !sameNavigationDomain(r.host, h2) {
			return "authority_boundary"
		}
	}
	if len(r.tail) > 2 && (r.tail[0] == '#' || r.tail[0] == '/' || r.tail[0] == '\\') {
		t := r.tail
		for len(t) > 0 && (t[0] == '#' || t[0] == '/' || t[0] == '\\') {
			t = t[1:]
		}
		if len(t) > 1 && t[0] == '@' && (r.tail[0] != '/' || r.tail[1] == '\\') {
			host, _, _ := takeOperand(t[1:], '/')
			if navigationHost(host) {
				return "authority_boundary"
			}
		}
	}
	if r.irregular || r.leading {
		if r.relative && len(r.tail) > 0 && r.tail[0] == '\\' && use != navigationDestination && r.slashes <= 2 {
			return ""
		}
		return "scheme_boundary"
	}
	hasPort := len(r.host) > 0 && r.host[0] != '[' && findByte(r.host, ':') >= 0
	if r.relative && (use == navigationDestination || hasPort) && (len(origin) == 0 || !sameNavigationDomain(origin, r.host)) {
		return "relative_authority"
	}
	return delegatedNavigationView(r.host, r.tail, false, r.relative)
}
