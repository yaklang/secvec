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
		basicCred := use != fetchDestination && findByte(hostAfter, ':') < 0 && findByte(u, ':') > 0 && simpleUserinfo(u)
		r.userinfo = at > 0 && (qualifiedName(u) || navigationHost(u) || (folded || basicCred) && simpleUserinfo(u))
		if !r.userinfo {
			return r, false
		}
		auth = hostAfter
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
	tld := host[i+1:]
	if len(tld) >= 6 && sliceHasPrefixASCII(tld, "xn--") {
		return true
	}
	for _, c := range tld {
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

func interiorTLDConfusion(auth []byte) bool {
	host, _, _ := takeOperand(auth, ':')
	var labels [12][]byte
	n := 0
	rem := host
	for len(rem) > 0 && n < len(labels) {
		seg, tail, more := takeOperand(rem, '.')
		if len(seg) == 0 {
			return false
		}
		labels[n] = seg
		n++
		if !more {
			rem = nil
			break
		}
		rem = tail
	}
	if len(rem) != 0 || n < 3 {
		return false
	}
	for i := 1; i <= n-2; i++ {
		if sliceHasPrefixASCII(labels[i], "example-") && len(labels[i]) > len("example-") {
			return true
		}
		if i <= n-3 && (eqFoldASCII(labels[i], "com") || eqFoldASCII(labels[i], "net") ||
			eqFoldASCII(labels[i], "org") || eqFoldASCII(labels[i], "edu") ||
			eqFoldASCII(labels[i], "gov") || eqFoldASCII(labels[i], "example")) {
			return true
		}
	}
	return false
}

// decodePunycodeLabel implements RFC 3492 Bootstring/Punycode decoding on a
// fixed stack buffer in zero heap allocations.
func decodePunycodeLabel(ace []byte, out *[64]rune) (int, bool) {
	if len(ace) == 0 || len(ace) > 63 {
		return 0, false
	}
	nLen := 0
	delim := findLastByte(ace, '-')
	idx := 0
	if delim >= 0 {
		for i := 0; i < delim; i++ {
			c := ace[i]
			if c >= 0x80 || nLen >= len(out) {
				return 0, false
			}
			out[nLen] = rune(c)
			nLen++
		}
		idx = delim + 1
	}
	n := int32(128)
	iVal := int32(0)
	bias := int32(72)
	for idx < len(ace) {
		oldi := iVal
		w := int32(1)
		for k := int32(36); ; k += 36 {
			if idx >= len(ace) {
				return 0, false
			}
			c := ace[idx]
			idx++
			var digit int32
			switch {
			case c >= 'a' && c <= 'z':
				digit = int32(c - 'a')
			case c >= 'A' && c <= 'Z':
				digit = int32(c - 'A')
			case c >= '0' && c <= '9':
				digit = int32(c-'0') + 26
			default:
				return 0, false
			}
			if digit > (0x7fffffff-iVal)/w {
				return 0, false
			}
			iVal += digit * w
			t := k - bias
			if t < 1 {
				t = 1
			} else if t > 26 {
				t = 26
			}
			if digit < t {
				break
			}
			if w > 0x7fffffff/(36-t) {
				return 0, false
			}
			w *= 36 - t
		}
		if nLen >= len(out) {
			return 0, false
		}
		outLen := int32(nLen + 1)
		delta := iVal - oldi
		if oldi == 0 {
			delta /= 700
		} else {
			delta /= 2
		}
		delta += delta / outLen
		k := int32(0)
		for delta > ((36-1)*26)/2 {
			delta /= 36 - 1
			k += 36
		}
		bias = k + ((36-1+1)*delta)/(delta+38)
		if iVal/outLen > 0x7fffffff-n {
			return 0, false
		}
		n += iVal / outLen
		if n < 0x80 || n > 0x10ffff || (n >= 0xd800 && n <= 0xdfff) {
			return 0, false
		}
		pos := int(iVal % outLen)
		copy(out[pos+1:nLen+1], out[pos:nLen])
		out[pos] = rune(n)
		nLen++
		iVal = int32(pos) + 1
	}
	return nLen, nLen > 0
}

// punycodeConfusableHost detects UTS #39 IDN homograph authorities via RFC 3492
// Punycode decoding: mixed Latin + Cyrillic/Greek labels (e.g. pаypal) or
// Cyrillic/Greek confusable script labels in multi-label domains, while keeping
// single-script Latin IDNs (e.g. xn--bcher-kva.example) and single-label CJK clean.
func punycodeConfusableHost(auth []byte) bool {
	if !hasToken(auth, "xn--") {
		return false
	}
	host, _, _ := takeOperand(auth, ':')
	totalLabels := 1
	for _, c := range host {
		if c == '.' {
			totalLabels++
		}
	}
	rem := host
	var runes [64]rune
	for len(rem) > 0 {
		label, tail, more := takeOperand(rem, '.')
		if !more {
			rem = nil
		} else {
			rem = tail
		}
		if len(label) <= 4 || !sliceHasPrefixASCII(label, "xn--") {
			continue
		}
		rn, ok := decodePunycodeLabel(label[4:], &runes)
		if !ok {
			continue
		}
		hasLatin, hasConfusable := false, false
		for j := 0; j < rn; j++ {
			cp := runes[j]
			switch {
			case cp >= 'a' && cp <= 'z', cp >= 'A' && cp <= 'Z',
				cp >= 0x00c0 && cp <= 0x024f, cp >= 0x1e00 && cp <= 0x1eff:
				hasLatin = true
			case cp >= 0x0370 && cp <= 0x03ff, cp >= 0x0400 && cp <= 0x052f:
				hasConfusable = true
			}
		}
		if hasConfusable && (hasLatin || totalLabels >= 2) {
			return true
		}
	}
	return false
}

func isStrictDomainHost(b []byte) bool {
	if len(b) < 4 || b[0] == '[' || findByte(b, ':') >= 0 || findByte(b, '.') <= 0 {
		return false
	}
	if !qualifiedName(b) {
		return false
	}
	i := findLastByte(b, '.')
	if len(b)-i < 3 {
		return false
	}
	for _, c := range b[i+1:] {
		if !isASCIIAlphaByte(c) {
			return false
		}
	}
	return true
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
	if interiorTLDConfusion(r.host) {
		return "authority_prefix_confusion"
	}
	if punycodeConfusableHost(r.host) {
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
	hasPort := len(r.host) > 0 && r.host[0] != '[' && findByte(r.host, ':') >= 0
	if r.relative && (use == navigationDestination || hasPort) && (len(origin) == 0 || !sameNavigationDomain(origin, r.host)) {
		return "relative_authority"
	}
	return delegatedNavigationView(r.host, r.tail, false, r.relative)
}
