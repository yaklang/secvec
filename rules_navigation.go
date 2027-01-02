package secvec

import (
	"github.com/yaklang/minirehs/ragel"
)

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

func readNavigationView(b []byte, use destinationUse, folded bool) (navigationRef, bool) {
	f := destinationSyntax.Read(b)
	return projectNavigation(b, &f, use, folded)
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
	f := destinationSyntax.Read(b)
	return projectedNavigationEdge(b, use, origin, &f)
}

func projectedNavigationEdge(b []byte, use destinationUse, origin []byte, f *ragel.ReferenceFacts) string {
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
	r, ok := projectNavigation(b, f, use, false)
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
	if interiorDomain(&f.Host) {
		return "authority_prefix_confusion"
	}
	if mixedIDN(&f.Host) {
		return "idn_homograph_authority"
	}
	if use == navigationDestination && len(r.host) > 2 && r.host[0] == '[' {
		return "ip_literal_authority"
	}
	if !r.relative && len(r.tail) > 4 && r.tail[0] == '#' && isStrictDomainHost(r.tail[1:]) && !sameNavigationDomain(r.host, r.tail[1:]) {
		return "fragment_authority_spoof"
	}
	if !r.relative && len(r.tail) > 6 && r.tail[0] == '?' && f.Tail.Amp < 0 {
		if at := f.Tail.Equal; at >= 2 && at <= 4 && isStrictDomainHost(r.tail[at+1:]) && !sameNavigationDomain(r.host, r.tail[at+1:]) {
			return "query_authority_spoof"
		}
	}
	if !r.relative && len(r.tail) > 8 && r.tail[0] == '/' && f.Tail.Query < 0 {
		if at := f.Tail.Equal; at >= 1 && routingKey(r.tail[1:at]) {
			v := r.tail[at+1:]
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
			if len(r.tail) <= 1 || f.Tail.Backslash >= 0 || f.Tail.Dot >= 0 || f.Tail.Slash >= 0 {
				return ""
			}
		}
		return "scheme_boundary"
	}
	hasPort := !f.Host.Bracketed && f.Host.Colon >= 0
	if r.relative && (use == navigationDestination || hasPort) && (len(origin) == 0 || !sameNavigationDomain(origin, r.host)) {
		return "relative_authority"
	}
	return delegatedRoute(r.host, r.tail, false, r.relative, &f.Tail)
}
