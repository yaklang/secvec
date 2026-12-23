package secvec

import "unicode/utf8"

// Preserve the spelling of the scheme and its delimiters. A plain
// absolute link is data. A changed authority requires a complete host
// and cannot be inferred from a slash, a query suffix or a mention.
type navigationRef struct {
	host, tail                             []byte
	relative, irregular, userinfo, leading bool
}

func readNavigation(b []byte, use destinationUse) (r navigationRef, ok bool) {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\t' || b[0] == '\r' || b[0] == '\n') {
		r.leading = r.leading || b[0] != ' '
		b = b[1:]
	}
	if len(b) < 5 {
		return r, false
	}
	r.relative = true
	if b[0]|32 == 'h' {
		r.relative = false
		var token [5]byte
		n := 0
		for len(b) > 0 && b[0] != ':' {
			c := b[0]
			b = b[1:]
			if c == '\t' || c == '\r' || c == '\n' || c == ' ' && use == navigationDestination {
				r.irregular = true
				continue
			}
			if n == len(token) || !isASCIIAlphaByte(c) {
				return r, false
			}
			token[n] = asciiLowerLUT[c]
			n++
		}
		if len(b) == 0 || string(token[:n]) != "http" && string(token[:n]) != "https" {
			return r, false
		}
		b = b[1:]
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
	end := len(b)
	for i, c := range b {
		if c <= ' ' || c == 127 || c == '<' || c == '>' || c == '"' || c == '\'' || c == 0x60 || c == '{' || c == '}' || c == '|' {
			return r, false
		}
		if end == len(b) && (c == '/' || c == '?' || c == '#' || c == '\\') {
			end = i
		}
	}
	if end < 3 || end > 384 {
		return r, false
	}
	auth := b[:end]
	r.tail = b[end:]
	// Scheme-relative path references in ordinary analytics fields are
	// not proof of an authority unless a target slot gives them that role.
	if n == 0 && !r.irregular && !r.leading && use == incidentalDestination && len(r.tail) != 0 {
		return r, false
	}
	r.irregular = r.irregular || n != 2 && (!r.relative || use != incidentalDestination || len(r.tail) > 1)
	if at := findLastByte(auth, '@'); at >= 0 {
		r.userinfo = at > 0 && qualifiedName(auth[:at])
		if !r.userinfo {
			return r, false
		}
		auth = auth[at+1:]
	}
	if !navigationHost(auth) {
		return r, false
	}
	r.host = auth
	return r, true
}

func navigationHost(auth []byte) bool {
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

func navigationEdge(b []byte, use destinationUse, origin []byte) string {
	r, ok := readNavigation(b, use)
	if !ok {
		return navigationWrapper(b)
	}
	if r.userinfo {
		return "authority_userinfo"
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
		if r.relative && len(r.tail) > 0 && r.tail[0] == '\\' && use != navigationDestination {
			return ""
		}
		return "scheme_boundary"
	}
	if r.relative && use == navigationDestination && (len(origin) == 0 || !sameNavigationDomain(origin, r.host)) {
		return "relative_authority"
	}
	return delegatedNavigation(r.host, r.tail, false)
}
