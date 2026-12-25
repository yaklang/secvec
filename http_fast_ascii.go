//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// disableExtendedFastScalar is toggled by differential tests against RegionScanner.
var disableExtendedFastScalar bool

func buildFastASCIIRejectFlags(e *payloadRulesEngine) [ragel.FlagWords]uint64 {
	m := e.textReject
	if id := e.flags.httpExecutable; id != 0 && id>>6 < ragel.FlagWords {
		m[id>>6] |= uint64(1) << (id & 63)
	}
	return m
}

func fastAbsentClassical(flags *[ragel.FlagWords]uint64, e *payloadRulesEngine, shape bool) (absent classicalPlan) {
	if !shape {
		const base = checkEncoded | checkExpression | checkAuthority | checkStructure
		if hasFastFlag(flags, e.flags.classicalMarkup) {
			return base
		}
		return base | checkMarkupAuth
	}
	if !hasFastFlag(flags, e.flags.classicalEncoded) {
		absent |= checkEncoded
	}
	if !hasFastFlag(flags, e.flags.classicalAuthority) {
		absent |= checkAuthority
	}
	if !hasFastFlag(flags, e.flags.classicalExpr) {
		absent |= checkExpression
	}
	if !hasFastFlag(flags, e.flags.classicalObject) {
		absent |= checkStructure
	}
	if !hasFastFlag(flags, e.flags.classicalMarkup) {
		absent |= checkMarkupAuth
	}
	return absent
}

// verifyCleanFastPublicHTTPURL proves in O(1) that an http:// or https:// URL
// whose single authority separator was captured at authEnd leaves
// uriAuthTrackState (obfSSRFRisk, obfRedirRisk) and uriRedirTrackState
// (bareOpenRedirScore) identically zero. Any non-standard authority, IP/numeric
// host, userinfo '@', bracket, backslash, space, or internal/rebinding domain
// returns false so RegionScanner runs full sub-machine evaluation.
func verifyCleanFastPublicHTTPURL(raw []byte, authEnd int, rawMask *[4]uint64) bool {
	if len(raw) < 6 || len(raw) >= 2048 {
		return false
	}
	if rawMask[0]&(1<<' '|1<<'\''|1<<'"'|1<<'<'|1<<'>') != 0 ||
		rawMask[1]&(1<<('@'&63)|1<<('['&63)|1<<('\\'&63)|1<<(']'&63)) != 0 {
		return false
	}
	s := raw
	if eq := findByte(s[:minInt(len(s), 17)], '='); eq > 0 && eq <= 16 {
		keyOK := true
		for i := 0; i < eq; i++ {
			c := s[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
				keyOK = false
				break
			}
		}
		if keyOK {
			s = s[eq+1:]
			if authEnd > 0 {
				authEnd -= eq + 1
			}
		}
	}
	if authEnd == 0 {
		// uriAuthTrackState is inactive; evalBareOpenRedir returns 0 immediately
		// whenever trimmed s does not begin with '/' or 'h'/'H'.
		return len(s) > 0 && s[0] != '/' && (s[0]|0x20) != 'h'
	}
	if len(s) < 11 {
		return false
	}
	if !((authEnd == 8 && sliceHasPrefixASCII(s, "https://")) ||
		(authEnd == 7 && sliceHasPrefixASCII(s, "http://"))) {
		return false
	}
	rest := s[authEnd:]
	if len(rest) < 4 || rest[0] == '/' {
		return false
	}
	authLen := len(rest)
	for i, c := range rest {
		if c == '/' || c == '?' || c == '#' {
			authLen = i
			break
		}
		if c == ')' || c == '}' || c == ',' || c == ';' {
			return false
		}
	}
	host := rest[:authLen]
	if colon := findLastByte(host, ':'); colon >= 0 {
		port := host[colon+1:]
		if len(port) == 0 || len(port) > 5 {
			return false
		}
		for _, pb := range port {
			if pb < '0' || pb > '9' {
				return false
			}
		}
		host = host[:colon]
	}
	if len(host) < 4 || len(host) > 128 || host[0] == '.' || host[0] == '-' ||
		host[len(host)-1] == '.' || host[len(host)-1] == '-' {
		return false
	}
	lastDot := -1
	prevDot := false
	for i, c := range host {
		if c == '.' {
			if prevDot {
				return false
			}
			prevDot = true
			lastDot = i
			continue
		}
		prevDot = false
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	if lastDot <= 0 || lastDot+2 >= len(host) {
		return false
	}
	for _, c := range host[lastDot+1:] {
		if !isASCIIAlphaByte(c) {
			return false
		}
	}
	if sliceHasSuffixASCII(host, ".nip.io") || sliceHasSuffixASCII(host, ".sslip.io") ||
		sliceHasSuffixASCII(host, ".xip.io") || sliceHasSuffixASCII(host, ".localtest.me") ||
		sliceHasSuffixASCII(host, ".lvh.me") || sliceHasSuffixASCII(host, ".vcap.me") ||
		sliceHasSuffixASCII(host, ".localhost") || sliceHasSuffixASCII(host, ".local") ||
		sliceHasSuffixASCII(host, ".internal") || sliceEqualASCII(host, "metadata.goog") {
		return false
	}
	return true
}

func hasFastFlag(flags *[ragel.FlagWords]uint64, id ragel.FlagID) bool {
	return id>>6 < ragel.FlagWords && (flags[id>>6]&(uint64(1)<<(id&63))) != 0
}

func fastFirstIdentASCII(data []byte) []byte {
	n := len(data)
	i := 0
	for i < n {
		b := data[i]
		if b <= ' ' || b == 0x7f {
			i++
			continue
		}
		if (b == '`' || b == '~') && i+2 < n && data[i+1] == b && data[i+2] == b {
			i += 3
			continue
		}
		if b == '/' && i+1 < n && data[i+1] == '*' {
			i += 2
			for i+1 < n && !(data[i] == '*' && data[i+1] == '/') {
				i++
			}
			if i+1 < n {
				i += 2
				continue
			}
			return nil
		}
		if b == '-' && i+1 < n && data[i+1] == '-' {
			i += 2
			for i < n && data[i] != '\n' && data[i] != '\r' {
				i++
			}
			continue
		}
		break
	}
	if i >= n {
		return nil
	}
	b0 := data[i]
	if !((b0|32)-'a' < 26 || b0 == '_') {
		return nil
	}
	start := i
	i++
	for i < n {
		c := data[i]
		if (c|32)-'a' < 26 || (c >= '0' && c <= '9') || c == '_' {
			i++
			continue
		}
		break
	}
	return data[start:i]
}

func fastHasGateQualifiedHead(data []byte) bool {
	id := fastFirstIdentASCII(data)
	switch len(id) {
	case 3:
		return eqFoldASCII(id, []byte("dig"))
	case 4:
		return eqFoldASCII(id, []byte("host")) || eqFoldASCII(id, []byte("ping")) ||
			eqFoldASCII(id, []byte("curl")) || eqFoldASCII(id, []byte("wget"))
	case 5:
		return eqFoldASCII(id, []byte("ping6"))
	case 8:
		return eqFoldASCII(id, []byte("nslookup"))
	default:
		return false
	}
}

func fastHasGateCmdHead(data []byte) bool {
	id := fastFirstIdentASCII(data)
	return len(id) == 3 && eqFoldASCII(id, []byte("cmd"))
}

func fastHasGateDisplayHead(data []byte) bool {
	id := fastFirstIdentASCII(data)
	switch len(id) {
	case 4:
		return eqFoldASCII(id, []byte("echo"))
	case 6:
		return eqFoldASCII(id, []byte("printf"))
	default:
		return false
	}
}
