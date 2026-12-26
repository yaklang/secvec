package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"unicode/utf8"
)

// Preserve the spelling of the scheme and its delimiters. A plain
// absolute link is data. A changed authority requires a complete host
// and cannot be inferred from a slash, a query suffix or a mention.
type navigationRef struct {
	structure                              ragel.HostFacts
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
	if n > 12 || r.relative && n < 2 && !(n == 1 && r.irregular) || len(b) < 4 {
		return r, false
	}
	r.slashes = uint8(n)
	end := len(b)
	encodedSlashBoundary := false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c <= ' ' || c == 127 || c == '<' || c == '>' || c == '"' || c == '\'' || c == 0x60 || c == '{' || c == '}' || c == '|' {
			return r, false
		}
		if end == len(b) && (c == '/' || c == '?' || c == '#' || c == '\\') {
			end = i
		}
		if end == len(b) && r.relative && c == '%' && i+2 < len(b) &&
			(sliceHasPrefixASCII(b[i:], "%2f") || sliceHasPrefixASCII(b[i:], "%5c")) {
			end = i
			encodedSlashBoundary = true
		}
	}
	auth := b[:end]
	r.tail = b[end:]
	if encodedSlashBoundary {
		r.irregular = true
	}
	if n == 0 && !r.relative && len(auth) > 4 && auth[0] == '.' {
		r.structure = destinationHost.Inspect(auth[1:])
		if !acceptsNavigationHost(auth[1:], &r.structure, false) {
			return r, false
		}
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
	if n == 1 && r.relative {
		if len(r.tail) == 0 {
			return r, false
		}
		if r.tail[0] == '\\' && (len(r.tail) <= 1 || findByte(r.tail[1:], '\\') >= 0 || findByte(r.tail[1:], '.') >= 0) {
			return r, false
		}
	}
	r.irregular = r.irregular || n != 2 && (!r.relative || use != incidentalDestination || len(r.tail) > 1 || n >= 4 && len(r.tail) == 1)
	if at := findLastByte(auth, '@'); at >= 0 {
		u := auth[:at]
		hostAfter := auth[at+1:]
		r.structure = destinationHost.Inspect(hostAfter)
		user := destinationHost.Inspect(u)
		simple := user.Simple && len(u) <= 64
		basicCred := use != fetchDestination && r.structure.Colon < 0 && user.Colon > 0 && simple
		r.userinfo = at > 0 && (qualifiedHost(&user) || acceptsNavigationHost(u, &user, false) || (folded || basicCred) && simple)
		if !r.userinfo {
			return r, false
		}
		auth = hostAfter
	} else {
		r.structure = destinationHost.Inspect(auth)
	}
	if !acceptsNavigationHost(auth, &r.structure, folded) {
		return r, false
	}
	r.host = auth
	return r, true
}

func navigationHost(auth []byte) bool {
	h := destinationHost.Inspect(auth)
	return acceptsNavigationHost(auth, &h, false)
}

func navigationAuthorityPrefix(b []byte) []byte {
	for i, c := range b {
		if c == '/' || c == '\\' || c == '?' || c == '#' {
			return b[:i]
		}
	}
	return b
}

func locationHeaderNavigationEdge(b []byte) string {
	if !sliceHasPrefixASCII(b, "location:") {
		return ""
	}
	val := trimScalar(b[len("location:"):])
	if len(val) < 5 {
		return ""
	}
	if idx := seekToken(val, "\\r\\nlocation:"); idx >= 0 {
		second := trimScalar(val[idx+len("\\r\\nlocation:"):])
		if r, ok := readNavigation(second, navigationDestination); ok && (!r.relative || r.irregular) {
			return "header_split_authority"
		}
	}
	if idx := seekToken(val, "\r\nlocation:"); idx >= 0 {
		second := trimScalar(val[idx+len("\r\nlocation:"):])
		if r, ok := readNavigation(second, navigationDestination); ok && (!r.relative || r.irregular) {
			return "header_split_authority"
		}
	}
	if idx := seekToken(val, "\nlocation:"); idx >= 0 {
		second := trimScalar(val[idx+len("\nlocation:"):])
		if r, ok := readNavigation(second, navigationDestination); ok && (!r.relative || r.irregular) {
			return "header_split_authority"
		}
	}
	if r, ok := readNavigation(val, navigationDestination); ok && (r.irregular || r.userinfo) {
		if r.userinfo {
			return "authority_userinfo"
		}
		return "scheme_boundary"
	}
	return ""
}

func punycodeConfusableHost(auth []byte) bool {
	h := destinationHost.Inspect(auth)
	return mixedIDN(&h)
}

func isStrictDomainHost(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	h := destinationHost.Inspect(b)
	return qualifiedHost(&h) && h.AlphaFinal && h.NameEnd-h.Last >= 2
}

func navigationEdge(b []byte, use destinationUse, origin []byte) string {
	if edge := locationHeaderNavigationEdge(b); edge != "" {
		return edge
	}
	if operandStarts(b, "\xe3\x80\x82\xe3\x80\x82") {
		rem := b[6:]
		if len(rem) > 0 && rem[0] == '/' {
			rem = rem[1:]
		}
		if validRouteToken(rem) && navigationHost(navigationAuthorityPrefix(rem)) {
			return "scheme_boundary"
		}
	}
	if use == navigationDestination && sliceHasPrefixASCII(b, "http%3a%2f%2f") && findByte(b, '&') < 0 && findByte(b, ' ') < 0 && len(b) <= 256 {
		var pbuf [256]byte
		if dec, ok := singlePercentDecodeUTF8(b, false, pbuf[:0]); ok {
			if rEnc, okEnc := readNavigation(dec, navigationDestination); okEnc && !rEnc.relative &&
				(len(origin) == 0 || !sameNavigationDomain(origin, rEnc.host)) {
				return "scheme_boundary"
			}
		}
	}
	if len(b) > 8 && b[0] == '/' && b[1] != '/' {
		if path, qPart, hasQ := takeOperand(b, '?'); hasQ {
			if findByte(path[1:], '/') < 0 {
				seg := stripNavigationExt(path[1:])
				if dispatchPathSegment(seg) || eqFoldASCII(seg, "r") || eqFoldASCII(seg, "proxy") ||
					eqFoldASCII(seg, "fetch") || eqFoldASCII(seg, "img") || eqFoldASCII(seg, "preview") ||
					(len(seg) >= 1 && len(seg) <= 4 && (hasToken(qPart, "\\") || hasToken(qPart, "%5c"))) {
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
		if len(origin) > 0 && sameNavigationDomain(origin, r.host) && findByte(b, ':') >= 0 {
			// Preserve same-origin authenticated webhook/service URLs while flagging cross-origin credential spoofing.
			if at := findByte(b, '@'); at > 8 && findByte(b[8:at], ':') > 0 {
				return ""
			}
		}
		return "authority_userinfo"
	}
	if interiorDomain(&r.structure) {
		return "authority_prefix_confusion"
	}
	if mixedIDN(&r.structure) {
		return "idn_homograph_authority"
	}
	if use == navigationDestination && len(r.host) > 2 && r.host[0] == '[' {
		return "ip_literal_authority"
	}
	if !r.relative && len(r.tail) > 4 && r.tail[0] == '#' && isStrictDomainHost(r.tail[1:]) && !sameNavigationDomain(r.host, r.tail[1:]) {
		return "fragment_authority_spoof"
	}
	if !r.relative && len(r.tail) > 6 && r.tail[0] == '?' && findByte(r.tail[1:], '&') < 0 {
		if k, v, hasEq := takeOperand(r.tail[1:], '='); hasEq && len(k) >= 1 && len(k) <= 3 && isStrictDomainHost(v) && !sameNavigationDomain(r.host, v) {
			return "query_authority_spoof"
		}
	}
	if !r.relative && len(r.tail) > 8 && r.tail[0] == '/' && findByte(r.tail, '?') < 0 {
		if k, v, hasEq := takeOperand(r.tail[1:], '='); hasEq && routingKey(k) {
			if edge := navigationEdge(v, navigationDestination, r.host); edge != "" {
				return edge
			}
		}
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
			if len(r.tail) <= 1 || findByte(r.tail[1:], '\\') >= 0 || findByte(r.tail[1:], '.') >= 0 || findByte(r.tail[1:], '/') >= 0 {
				return ""
			}
		}
		return "scheme_boundary"
	}
	hasPort := !r.structure.Bracketed && r.structure.Colon >= 0
	if r.relative && (use == navigationDestination || hasPort) && (len(origin) == 0 || !sameNavigationDomain(origin, r.host)) {
		return "relative_authority"
	}
	return delegatedNavigationView(r.host, r.tail, false, r.relative)
}
