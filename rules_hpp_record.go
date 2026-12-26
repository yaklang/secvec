package secvec

import (
	"encoding/base64"
	"math/bits"
)

func hppAuthorityConflict(name, a, b []byte) bool {
	if len(a) == 0 || len(b) == 0 || a[0] == '"' || a[0] == '\'' || b[0] == '"' || b[0] == '\'' {
		return false
	}
	if string(a) == string(b) {
		return false
	}
	if string(name) == "_method" {
		return hppOverrideVerb(a) && hppOverrideVerb(b) && !eqFoldASCII(a, string(b))
	}
	switch {
	case eqFoldASCII(name, "role"), eqFoldASCII(name, "roles"), eqFoldASCII(name, "user_role"),
		eqFoldASCII(name, "account_role"), eqFoldASCII(name, "scope"),
		eqFoldASCII(name, "permission"), eqFoldASCII(name, "permissions"),
		eqFoldASCII(name, "privilege"), eqFoldASCII(name, "privileges"),
		eqFoldASCII(name, "group"), eqFoldASCII(name, "type"):
		return (isHighRoleVal(a) && isLowRoleVal(b)) || (isHighRoleVal(b) && isLowRoleVal(a))
	case eqFoldASCII(name, "access_level"), eqFoldASCII(name, "level"), eqFoldASCII(name, "tier"):
		if (isHighRoleVal(a) && isLowRoleVal(b)) || (isHighRoleVal(b) && isLowRoleVal(a)) {
			return true
		}
		na, oka := parseSmallNonNegInt(a)
		nb, okb := parseSmallNonNegInt(b)
		return oka && okb && min(na, nb) <= 1 && max(na, nb) >= 5
	case eqFoldASCII(name, "admin"), eqFoldASCII(name, "is_admin"), eqFoldASCII(name, "isadmin"),
		eqFoldASCII(name, "superuser"), eqFoldASCII(name, "debug"), eqFoldASCII(name, "debug_mode"),
		eqFoldASCII(name, "auth"), eqFoldASCII(name, "authorized"):
		return (isBoolTrueVal(a) && isBoolFalseVal(b)) || (isBoolTrueVal(b) && isBoolFalseVal(a))
	case eqFoldASCII(name, "access"), eqFoldASCII(name, "visibility"):
		return (isAccessHighVal(a) && isAccessLowVal(b)) || (isAccessHighVal(b) && isAccessLowVal(a))
	case eqFoldASCII(name, "action"), eqFoldASCII(name, "op"), eqFoldASCII(name, "operation"):
		return (isDestructiveActionVal(a) && isReadOnlyActionVal(b)) || (isDestructiveActionVal(b) && isReadOnlyActionVal(a))
	case eqFoldASCII(name, "status"), eqFoldASCII(name, "approved"), eqFoldASCII(name, "verified"),
		eqFoldASCII(name, "authenticated"):
		return (isApprovedHighVal(a) && isApprovedLowVal(b)) || (isApprovedHighVal(b) && isApprovedLowVal(a)) ||
			(isStatusActiveVal(a) && isStatusTerminatedVal(b)) || (isStatusActiveVal(b) && isStatusTerminatedVal(a))
	case eqFoldASCII(name, "cmd"), eqFoldASCII(name, "command"), eqFoldASCII(name, "exec"):
		return (isShellShortCmd(a) || isShellShortCmd(b)) && !eqFoldASCII(a, string(b))
	case eqFoldASCII(name, "price"), eqFoldASCII(name, "unit_price"), eqFoldASCII(name, "amount"),
		eqFoldASCII(name, "total"), eqFoldASCII(name, "cost"):
		fa, oka := parseSimpleDecimal(a)
		fb, okb := parseSimpleDecimal(b)
		if !oka || !okb {
			return false
		}
		if (fa >= 1.0 && fb >= 0.0 && fb < 1.0 && (fb == 0.0 || findByte(b, '.') >= 0)) ||
			(fb >= 1.0 && fa >= 0.0 && fa < 1.0 && (fa == 0.0 || findByte(a, '.') >= 0)) {
			return true
		}
		if (fa < 0 || fb < 0) && fa != fb {
			return true
		}
		if eqFoldASCII(name, "amount") {
			lo, hi := fa, fb
			if lo > hi {
				lo, hi = hi, lo
			}
			if lo > 0 && hi >= 50.0*lo {
				return true
			}
		}
	}
	return false
}

func hppOverrideVerb(v []byte) bool {
	return isStandardHTTPMethodOverride(v) || eqFoldASCII(v, "connect") || eqFoldASCII(v, "trace")
}

func isHighRoleVal(v []byte) bool {
	return eqFoldASCII(v, "admin") || eqFoldASCII(v, "administrator") || eqFoldASCII(v, "root") ||
		eqFoldASCII(v, "superuser") || eqFoldASCII(v, "system") || eqFoldASCII(v, "owner")
}

func isLowRoleVal(v []byte) bool {
	return eqFoldASCII(v, "user") || eqFoldASCII(v, "guest") || eqFoldASCII(v, "member") ||
		eqFoldASCII(v, "reader") || eqFoldASCII(v, "viewer") || eqFoldASCII(v, "read") ||
		eqFoldASCII(v, "editor") || eqFoldASCII(v, "staff") || eqFoldASCII(v, "anon") ||
		eqFoldASCII(v, "anonymous") || eqFoldASCII(v, "normal")
}

func isBoolTrueVal(v []byte) bool {
	return string(v) == "1" || eqFoldASCII(v, "true")
}

func isBoolFalseVal(v []byte) bool {
	return string(v) == "0" || eqFoldASCII(v, "false")
}

func isApprovedHighVal(v []byte) bool {
	return eqFoldASCII(v, "approved") || eqFoldASCII(v, "yes") || eqFoldASCII(v, "true") ||
		string(v) == "1" || eqFoldASCII(v, "verified") || eqFoldASCII(v, "admin")
}

func isApprovedLowVal(v []byte) bool {
	return eqFoldASCII(v, "pending") || eqFoldASCII(v, "no") || eqFoldASCII(v, "false") ||
		string(v) == "0" || eqFoldASCII(v, "unverified") || eqFoldASCII(v, "rejected") || eqFoldASCII(v, "guest")
}

func isAccessHighVal(v []byte) bool {
	return eqFoldASCII(v, "private") || eqFoldASCII(v, "internal") || eqFoldASCII(v, "admin") || eqFoldASCII(v, "restricted")
}

func isAccessLowVal(v []byte) bool {
	return eqFoldASCII(v, "public") || eqFoldASCII(v, "open") || eqFoldASCII(v, "guest") || eqFoldASCII(v, "anonymous")
}

func isDestructiveActionVal(v []byte) bool {
	return eqFoldASCII(v, "delete") || eqFoldASCII(v, "drop") || eqFoldASCII(v, "destroy") ||
		eqFoldASCII(v, "purge") || eqFoldASCII(v, "grant") || eqFoldASCII(v, "admin") || eqFoldASCII(v, "exec")
}

func isReadOnlyActionVal(v []byte) bool {
	return eqFoldASCII(v, "view") || eqFoldASCII(v, "read") || eqFoldASCII(v, "list") ||
		eqFoldASCII(v, "get") || eqFoldASCII(v, "show") || eqFoldASCII(v, "search")
}

func isStatusActiveVal(v []byte) bool {
	return eqFoldASCII(v, "active") || eqFoldASCII(v, "enabled")
}

func isStatusTerminatedVal(v []byte) bool {
	return eqFoldASCII(v, "deleted") || eqFoldASCII(v, "disabled") || eqFoldASCII(v, "revoked") || eqFoldASCII(v, "banned")
}

func isSuperuserPrincipal(v []byte) bool {
	return eqFoldASCII(v, "admin") || eqFoldASCII(v, "root") || eqFoldASCII(v, "superuser")
}

func parseSmallNonNegInt(b []byte) (int, bool) {
	if len(b) == 0 || len(b) > 6 {
		return 0, false
	}
	n := 0
	for _, c := range b {
		if !jsonDigit(c) {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, true
}

func isDigitsOrCommaDigits(b []byte) bool {
	if len(b) == 0 || b[0] == ',' || b[len(b)-1] == ',' {
		return false
	}
	prevComma := false
	for _, c := range b {
		if c == ',' {
			if prevComma {
				return false
			}
			prevComma = true
			continue
		}
		if !jsonDigit(c) {
			return false
		}
		prevComma = false
	}
	return true
}

func isShellShortCmd(v []byte) bool {
	return eqFoldASCII(v, "id") || eqFoldASCII(v, "whoami") || eqFoldASCII(v, "ls") ||
		eqFoldASCII(v, "pwd") || eqFoldASCII(v, "uname") || eqFoldASCII(v, "cat") ||
		eqFoldASCII(v, "env") || eqFoldASCII(v, "sh") || eqFoldASCII(v, "bash") || eqFoldASCII(v, "status")
}

func parseSimpleDecimal(b []byte) (float64, bool) {
	if len(b) == 0 || len(b) > 20 {
		return 0, false
	}
	neg := false
	i := 0
	if b[0] == '-' {
		neg = true
		i = 1
	} else if b[0] == '+' {
		i = 1
	}
	if i >= len(b) {
		return 0, false
	}
	var val float64
	digits := 0
	for i < len(b) && jsonDigit(b[i]) {
		val = val*10 + float64(b[i]-'0')
		digits++
		i++
	}
	if i < len(b) && b[i] == '.' {
		i++
		frac := 0.1
		for i < len(b) && jsonDigit(b[i]) {
			val += float64(b[i]-'0') * frac
			frac *= 0.1
			digits++
			i++
		}
	}
	if digits == 0 || i != len(b) {
		return 0, false
	}
	if neg {
		val = -val
	}
	return val, true
}

// Raw list properties are shared by wire integrity, list parsing and the
// escaped fallback. Private URL layers get their own independent facts.
const (
	hppOverlong = iota
	hppAmp
	hppSemi
	hppComma
	hppEq
	hppBreak
	hppEscAmp
	hppDoubleAmp
)

var hppPercentPatterns = []miniMaskACPat{
	{hppOverlong, "%c0%af"}, {hppOverlong, "%e0%80%af"}, {hppOverlong, "%f0%80%80%af"},
	{hppOverlong, "%c0%ae"}, {hppOverlong, "%u0027"}, {hppOverlong, "%u0022"},
	{hppOverlong, "%u002f"}, {hppOverlong, "%u003c"}, {hppOverlong, "%u005c"},
	{hppComma, "%2c"}, {hppEscAmp, "%26"}, {hppDoubleAmp, "%2526"},
}

var (
	hppPercentTokens = newMiniMaskAC(hppPercentPatterns)
	hppAllTokens     = newMiniMaskAC(append([]miniMaskACPat{
		{hppAmp, "&"}, {hppSemi, ";"}, {hppComma, ","}, {hppEq, "="},
		{hppBreak, "\n"}, {hppBreak, "\r"}, {hppBreak, "<"},
	}, hppPercentPatterns...))
	hppLineBreak = newMiniMaskAC([]miniMaskACPat{{0, "%0a"}})
)

type hppRecordMatcher struct{}

var hppRecordTokens hppRecordMatcher

func (hppRecordMatcher) matches(s []byte) uint64 {
	return hppAllTokens.matches(s)
}

func hasPercent0A(s []byte) bool {
	return hppLineBreak.matches(s) != 0
}

var (
	jwtDecomposedHeader = newTrackLiteral("header={")
	jwtDecomposedSig    = newTrackLiteral("signature=")
)

// matchesMasked uses the untrimmed track byte-presence mask m to resolve all
// non-whitespace single-byte facts in O(1), checking '\n'/'\r' or '%'-tokens
// only when m proves they can exist in s.
func (hppRecordMatcher) matchesMasked(s []byte, m *[4]uint64) uint64 {
	return hppRecordTokens.matchesModeMasked(s, true, m)
}

func (hppRecordMatcher) matchesModeMasked(s []byte, isOuter bool, m *[4]uint64) uint64 {
	if m == nil {
		return hppRecordTokens.matches(s)
	}
	m0 := m[0]
	var facts uint64
	if m0&(1<<'&') != 0 {
		facts |= 1 << hppAmp
	}
	if m0&(1<<';') != 0 {
		facts |= 1 << hppSemi
	}
	if m0&(1<<',') != 0 {
		facts |= 1 << hppComma
	}
	if m0&(1<<'=') != 0 {
		facts |= 1 << hppEq
	}
	if m0&(1<<'<') != 0 || m0&(1<<'\n'|1<<'\r') != 0 && (findByte(s, '\n') >= 0 || findByte(s, '\r') >= 0) {
		facts |= 1 << hppBreak
	}
	if m0&(1<<'%') != 0 {
		if isOuter {
			facts |= hppPercentTokens.matchesMasked(s, m)
		} else if maskHas(m, '2') && (maskHas(m, '6') || facts&(1<<hppComma) == 0 && maskLetter(m, 'c')) {
			facts |= hppPercentTokens.matches(s) & (1<<hppEscAmp | 1<<hppComma | 1<<hppDoubleAmp)
		}
	}
	return facts
}

func overlongOrUEscapeProof(raw []byte) bool {
	return len(raw) >= 6 && findByte(raw, '%') >= 0 && hppPercentTokens.matches(raw)&(1<<hppOverlong) != 0
}

func isHPPIdent(b []byte) bool {
	if len(b) == 0 || len(b) > 33 || (!isASCIIAlphaByte(b[0]) && b[0] != '_') {
		return false
	}
	for i := 1; i < len(b); i++ {
		if !isIdentByteASCII(b[i]) && b[i] != '-' {
			return false
		}
	}
	return true
}

func parseBracketKey(b []byte) (root, subs []byte, ok bool) {
	if len(b) == 0 || (!isASCIIAlphaByte(b[0]) && b[0] != '_') {
		return nil, nil, false
	}
	i := 1
	for i < len(b) && isIdentByteASCII(b[i]) {
		i++
	}
	if i > 32 {
		return nil, nil, false
	}
	root = b[:i]
	subs = b[i:]
	rem := subs
	for len(rem) > 0 {
		if rem[0] != '[' {
			return nil, nil, false
		}
		rb := findByte(rem[1:], ']')
		if rb < 0 {
			return nil, nil, false
		}
		for k := 0; k < rb; k++ {
			if !isIdentByteASCII(rem[1+k]) {
				return nil, nil, false
			}
		}
		rem = rem[1+rb+1:]
	}
	return root, subs, true
}

func isDottedKey(b []byte) bool {
	if findByte(b, '.') <= 0 {
		return false
	}
	rem := b
	segs := 0
	for len(rem) > 0 {
		seg, tail, has := takeOperand(rem, '.')
		if len(seg) == 0 || len(seg) > 25 || (!isASCIIAlphaByte(seg[0]) && seg[0] != '_') {
			return false
		}
		for i := 1; i < len(seg); i++ {
			if !isIdentByteASCII(seg[i]) {
				return false
			}
		}
		segs++
		if !has {
			break
		}
		rem = tail
	}
	return segs >= 2
}

func urlUnquoteLoose(raw []byte, plusSpace bool, dst []byte) []byte {
	if cap(dst) < len(raw) {
		return raw
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] == '%' && i+2 < len(raw) && isHexChar(raw[i+1]) && isHexChar(raw[i+2]) {
			b := (decodeHexNibble(raw[i+1]) << 4) | decodeHexNibble(raw[i+2])
			dst = append(dst, b)
			i += 2
			continue
		}
		if plusSpace && raw[i] == '+' {
			dst = append(dst, ' ')
			continue
		}
		dst = append(dst, raw[i])
	}
	return dst
}

func isDigitsOnly(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if !jsonDigit(c) {
			return false
		}
	}
	return true
}

const (
	hppKindScalar     uint8 = 1 << 0
	hppKindAppend     uint8 = 1 << 1
	hppKindExplicit   uint8 = 1 << 2
	hppKindMember     uint8 = 1 << 3
	hppKindLeafScalar uint8 = 1 << 4
)

func hppAssignmentListProof(s []byte, isOuter bool) scalarProof {
	p, _ := hppRecordProofMode(s, isOuter, false)
	return p
}

func hppAssignmentListProofMode(s []byte, isOuter, allowFullScalarAuthority bool) scalarProof {
	p, _ := hppRecordProofMode(s, isOuter, allowFullScalarAuthority)
	return p
}

func hppRecordProof(s []byte, isOuter bool) (scalarProof, bool) {
	return hppRecordProofMode(s, isOuter, false)
}

func hppRecordProofMode(s []byte, isOuter, allowFullScalarAuthority bool) (scalarProof, bool) {
	return hppRecordProofMasked(s, isOuter, allowFullScalarAuthority, nil)
}

func hppRecordProofMasked(s []byte, isOuter, allowFullScalarAuthority bool, m *[4]uint64) (scalarProof, bool) {
	return hppRecordProofTokens(s, isOuter, allowFullScalarAuthority, m, unknownScalarFacts)
}

func hppRecordProofTokens(s []byte, isOuter, allowFullScalarAuthority bool, m *[4]uint64, records scalarFacts) (scalarProof, bool) {
	originalLen := len(s)
	s = trimScalar(s)
	if len(s) < 5 {
		return scalarProof{}, false
	}
	if len(s) > maxProofBytes {
		return scalarProof{}, isOuter && overlongOrUEscapeProof(s)
	}
	if !isOuter && (sliceHasPrefixASCII(s, "http://") || sliceHasPrefixASCII(s, "https://") || sliceHasPrefixASCII(s, "data:")) {
		return scalarProof{}, false
	}
	facts := uint64(records) & scalarListMask
	if !records.exact() || originalLen != len(s) {
		facts = hppRecordTokens.matchesModeMasked(s, isOuter, m)
	}
	if isOuter && facts&(1<<hppOverlong) != 0 {
		return scalarProof{}, true
	}
	return hppListWithFacts(s, isOuter, facts, true, allowFullScalarAuthority), false
}

func hppListWithFacts(s []byte, isOuter bool, facts uint64, allowEscape, allowFullScalarAuthority bool) scalarProof {
	if len(s) < 5 || len(s) > maxProofBytes || facts&(1<<hppBreak) != 0 ||
		sliceHasPrefixASCII(s, "http://") || sliceHasPrefixASCII(s, "https://") || sliceHasPrefixASCII(s, "data:") {
		return scalarProof{}
	}
	escaped := allowEscape && len(s) <= 1024 && facts&(1<<hppAmp) == 0 && facts&(1<<hppEscAmp|1<<hppDoubleAmp) != 0
	if s[0] == '?' && !isOuter {
		if len(s) > 1 && s[1] == '?' {
			return scalarProof{}
		}
		s = s[1:]
	}
	if len(s) < 5 {
		return scalarProof{}
	}
	c0 := s[0]
	if !(isASCIIAlphaByte(c0) || c0 == '_' || c0 == '%' || c0 == '+' || c0 == '.' || c0 == '?') {
		return scalarProof{}
	}
	if facts&(1<<hppEq) != 0 && facts&(1<<hppAmp|1<<hppSemi|1<<hppComma) != 0 {
		if p := hppAssignmentListCore(s, isOuter, facts, allowFullScalarAuthority); p.family != "" {
			return p
		}
	}
	if !escaped {
		return scalarProof{}
	}
	var u1buf, u2buf [1024]byte
	u1 := urlUnquoteLoose(s, true, u1buf[:0])
	if facts&(1<<hppEq) != 0 {
		outerK, outerV, _ := takeOperand(s, '=')
		if !sliceHasPrefixASCII(outerV, "http%3a") && !sliceHasPrefixASCII(outerV, "https%3a") &&
			!sliceHasPrefixASCII(outerV, "http://") && !sliceHasPrefixASCII(outerV, "https://") {
			for pass := 0; pass < 2; pass++ {
				cand := u1
				if pass == 1 {
					if findByte(u1, '%') < 0 && findByte(u1, '+') < 0 {
						break
					}
					cand = urlUnquoteLoose(u1, true, u2buf[:0])
				}
				trimmed := trimScalar(cand)
				child := hppRecordTokens.matches(trimmed)
				if child&(1<<hppAmp|1<<hppEq) == 1<<hppAmp|1<<hppEq && string(cand) != string(s) {
					if p := hppListWithFacts(trimmed, false, child, false, true); p.family != "" {
						return p
					}
					var kbuf [64]byte
					uk := urlUnquoteLoose(outerK, false, kbuf[:0])
					uk, _, _ = takeOperand(uk, '&')
					if isHPPIdent(uk) {
						s0, rest, has := takeOperand(cand, '&')
						if has && findByte(rest, '&') < 0 {
							sk0, sv0, ok0 := takeOperand(s0, '=')
							sk1, sv1, ok1 := takeOperand(rest, '=')
							if ok1 && eqFoldASCII(sk0, string(uk)) && eqFoldASCII(sk1, string(uk)) &&
								(facts&(1<<hppDoubleAmp) != 0 || eqFoldASCII(uk, "cmd") || eqFoldASCII(uk, "role") ||
									eqFoldASCII(uk, "admin") || eqFoldASCII(uk, "is_admin") || eqFoldASCII(uk, "user") || eqFoldASCII(uk, "id")) {
								if !ok0 || string(sv0) != string(sv1) {
									return scalarProof{ClassHPP, "hpp_smuggled_separator"}
								}
							}
						}
					}
				}
			}
		}
	} else if findByte(u1, '&') >= 0 && findByte(u1, '=') >= 0 {
		s0, rest, has := takeOperand(u1, '&')
		if has && findByte(rest, '&') < 0 {
			k0, v0, ok0 := takeOperand(s0, '=')
			k1, v1, ok1 := takeOperand(rest, '=')
			if ok0 && ok1 && isHPPIdent(k0) && eqFoldASCII(k0, string(k1)) && string(v0) != string(v1) {
				return scalarProof{ClassHPP, "hpp_encoded_duplicate"}
			}
		}
	}
	return scalarProof{}
}

func hppAddParentKind(parents *[32]struct {
	path  [48]byte
	plen  int
	kinds uint8
}, nParents *int, path []byte, kind uint8) {
	if len(path) == 0 || len(path) > 48 {
		return
	}
	for i := 0; i < *nParents; i++ {
		if parents[i].plen == len(path) && string(parents[i].path[:parents[i].plen]) == string(path) {
			parents[i].kinds |= kind
			return
		}
	}
	if *nParents < len(parents) {
		idx := *nParents
		copy(parents[idx].path[:], path)
		parents[idx].plen = len(path)
		parents[idx].kinds = kind
		*nParents = idx + 1
	}
}

func hppAssignmentListCore(s []byte, isOuter bool, facts uint64, allowFullScalarAuthority bool) scalarProof {
	hasAmp := facts&(1<<hppAmp) != 0
	hasSemi := facts&(1<<hppSemi) != 0

	// 1. Single key=v1,v2 comma-joined authority conflict
	if !hasAmp && !hasSemi {
		k1, v1, _ := takeOperand(s, '=')
		var vbuf [512]byte
		if len(v1) <= len(vbuf) {
			uv1 := urlUnquoteLoose(v1, true, vbuf[:0])
			if cidx := findByte(uv1, ','); cidx > 0 && findByte(uv1[cidx+1:], ',') < 0 {
				if hppAuthorityConflict(k1, uv1[:cidx], uv1[cidx+1:]) {
					return scalarProof{ClassHPP, "hpp_comma_role"}
				}
			}
		}
	}

	// 2. Semicolon / mixed [&;] parameter list
	if hasSemi {
		if p := hppSemicolonListProof(s); p.family != "" {
			return p
		}
	}

	if !hasAmp {
		return scalarProof{}
	}

	return hppAmpersandList(s, isOuter, facts, allowFullScalarAuthority)
}

// hppPlainDistinctAssignments returns true when s consists solely of 2..32
// distinct case-folded plain-identifier `key=value` pairs with no bracketed,
// dotted, space-padded, escaped, method-override, Content-Length, or comma-role
// triggers, allowing benign multi-parameter queries/forms to skip the 24 KiB
// hppAmpersandListSlow arena.
func hppPlainDistinctAssignments(s []byte, facts uint64) bool {
	const escapes = uint16(segmentPercent | segmentPlus)
	var hashes [32]uint32
	n := 0
	pos := 0
	for pos < len(s) {
		if n >= len(hashes) {
			return false
		}
		eq, keyFlags := queryKeySpan.Scan(s[pos:])
		if eq <= 0 || eq > 48 || pos+eq >= len(s) || s[pos+eq] != '=' {
			return true // invalid assignment syntax: hppAmpersandListSlow immediately returns {}
		}
		if keyFlags&escapes != 0 {
			return false
		}
		k := s[pos : pos+eq]
		h := uint32(2166136261)
		for i := 0; i < len(k); i++ {
			c := k[i]
			if !isIdentByteASCII(c) && c != '-' {
				return false
			}
			h = (h ^ uint32(asciiLowerLUT[c])) * 16777619
		}
		if eqFoldASCII(k, "_method") || eqFoldASCII(k, "http_method") || eqFoldASCII(k, "x-http-method-override") ||
			eqFoldASCII(k, "content-length") || eqFoldASCII(k, "content_length") {
			return false
		}
		valueAt := pos + eq + 1
		size, valueFlags := querySpan.Scan(s[valueAt:])
		segEnd := valueAt + size
		v := s[valueAt:segEnd]
		if valueFlags&uint16(segmentPercent) != 0 && facts&(1<<hppEscAmp|1<<hppDoubleAmp) != 0 {
			return false
		}
		if (findByte(v, ',') >= 0 || valueFlags&uint16(segmentPercent) != 0) &&
			(eqFoldASCII(k, "role") || eqFoldASCII(k, "roles") || eqFoldASCII(k, "user_role") || eqFoldASCII(k, "access_level")) {
			return false
		}
		for j := 0; j < n; j++ {
			if hashes[j] == h {
				return false
			}
		}
		hashes[n] = h
		n++
		if segEnd >= len(s) {
			break
		}
		pos = segEnd + 1
		if pos == len(s) {
			return true
		}
	}
	return true
}

func hppAmpersandList(s []byte, isOuter bool, facts uint64, allowFullScalarAuthority bool) scalarProof {
	if hppPlainDistinctAssignments(s, facts) {
		return scalarProof{}
	}
	return hppAmpersandListSlow(s, isOuter, facts, allowFullScalarAuthority)
}

func hppAmpersandListSlow(s []byte, isOuter bool, facts uint64, allowFullScalarAuthority bool) scalarProof {
	// 3. '&'-separated assignment list (2..32 pairs) using integer arena offsets (0 pointer escapes)
	type span struct{ a, b int }
	type kvPair struct {
		rawK, rawV        span
		uk, ukDec, uv, u2 span
	}
	var pairs [32]kvPair
	var decArena [4 * maxProofBytes]byte
	arenaUsed := copy(decArena[:], s)
	sView := decArena[:arenaUsed]

	nPairs := 0
	pos := 0
	for pos < len(sView) {
		// A key stops at either delimiter. A value owns any subsequent '='.
		// Reuse escape flags from delimiting each span for both decode layers.
		const escapes = uint16(segmentPercent | segmentPlus)
		eq, keyFlags := queryKeySpan.Scan(sView[pos:])
		if eq <= 0 || eq > 48 || pos+eq >= len(sView) || sView[pos+eq] != '=' || nPairs >= len(pairs) {
			return scalarProof{}
		}
		valueAt := pos + eq + 1
		size, valueFlags := querySpan.Scan(sView[valueAt:])
		segEnd := valueAt + size
		hasNext := segEnd < len(sView)
		rkSpan := span{pos, pos + eq}
		rvSpan := span{valueAt, segEnd}

		ukDecSpan := rkSpan
		if keyFlags&escapes != 0 {
			if arenaUsed+(rkSpan.b-rkSpan.a) <= len(decArena) {
				out := urlUnquoteLoose(sView[rkSpan.a:rkSpan.b], true, decArena[arenaUsed:arenaUsed])
				ukDecSpan = span{arenaUsed, arenaUsed + len(out)}
				arenaUsed += len(out)
			}
		}
		ukSpan := rkSpan
		if !isOuter {
			ukSpan = ukDecSpan
		}

		uvSpan := rvSpan
		if valueFlags&escapes != 0 {
			if arenaUsed+(rvSpan.b-rvSpan.a) <= len(decArena) {
				out := urlUnquoteLoose(sView[rvSpan.a:rvSpan.b], true, decArena[arenaUsed:arenaUsed])
				uvSpan = span{arenaUsed, arenaUsed + len(out)}
				arenaUsed += len(out)
			}
		}
		u2Span := uvSpan
		if valueFlags&uint16(segmentPercent) != 0 && (findByte(decArena[uvSpan.a:uvSpan.b], '%') >= 0 || findByte(decArena[uvSpan.a:uvSpan.b], '+') >= 0) {
			if arenaUsed+(uvSpan.b-uvSpan.a) <= len(decArena) {
				out := urlUnquoteLoose(decArena[uvSpan.a:uvSpan.b], true, decArena[arenaUsed:arenaUsed])
				u2Span = span{arenaUsed, arenaUsed + len(out)}
				arenaUsed += len(out)
			}
		}

		pairs[nPairs] = kvPair{rawK: rkSpan, rawV: rvSpan, uk: ukSpan, ukDec: ukDecSpan, uv: uvSpan, u2: u2Span}
		nPairs++
		if !hasNext {
			break
		}
		pos = segEnd + 1
		if pos == len(sView) {
			return scalarProof{}
		}
	}
	if nPairs < 2 {
		return scalarProof{}
	}

	var parents [32]struct {
		path  [48]byte
		plen  int
		kinds uint8
	}
	nParents := 0

	type rootEntry struct {
		exact     [33]byte
		elen      int
		scalars   [8]span
		nScalars  int
		appends   [8]span
		nAppends  int
		hasScalar bool
		hasArray  bool
	}
	var roots [24]rootEntry
	nRoots := 0

	type phpEntry struct {
		canon [33]byte
		clen  int
		uk    span
		uv    span
	}
	var phpSeen [32]phpEntry
	nPHP := 0

	type dotEntry struct {
		key, val span
	}
	var dots [8]dotEntry
	nDots := 0

	hasOverrideVerb := false
	hasPrivSibling := false
	seenFormCL := false
	firstFormCL := 0

	for idx := 0; idx < nPairs; idx++ {
		p := pairs[idx]
		rawK := decArena[p.rawK.a:p.rawK.b]
		rawV := decArena[p.rawV.a:p.rawV.b]
		uk := decArena[p.uk.a:p.uk.b]
		ukDec := decArena[p.ukDec.a:p.ukDec.b]
		uv := decArena[p.uv.a:p.uv.b]
		u2 := decArena[p.u2.a:p.u2.b]

		if (eqFoldASCII(ukDec, "_method") || eqFoldASCII(rawK, "_method")) && eqFoldASCII(uv, "delete") {
			return scalarProof{ClassHTTPSmuggling, "form_method_override_delete"}
		}
		if eqFoldASCII(ukDec, "content-length") || eqFoldASCII(ukDec, "content_length") {
			if clv, neg, ok := parseSignedHeaderInt(trimScalar(uv)); ok {
				if neg {
					return scalarProof{ClassHTTPSmuggling, "form_negative_content_length"}
				}
				if seenFormCL && clv != firstFormCL {
					return scalarProof{ClassHTTPSmuggling, "form_duplicate_content_length"}
				}
				seenFormCL = true
				firstFormCL = clv
			}
		}
		if (eqFoldASCII(rawK, "_method") || eqFoldASCII(rawK, "http_method") || eqFoldASCII(rawK, "x-http-method-override")) &&
			(eqFoldASCII(rawV, "delete") || eqFoldASCII(rawV, "put") || eqFoldASCII(rawV, "patch")) {
			hasOverrideVerb = true
		}
		if ((eqFoldASCII(rawK, "admin") || eqFoldASCII(rawK, "is_admin") || eqFoldASCII(rawK, "isadmin")) && isBoolTrueVal(rawV)) ||
			(eqFoldASCII(rawK, "role") && (eqFoldASCII(rawV, "admin") || eqFoldASCII(rawV, "root") || eqFoldASCII(rawV, "superuser"))) {
			hasPrivSibling = true
		}

		// Inner double-encoded & repeating same base key
		if facts&(1<<hppDoubleAmp) != 0 && hasToken(rawV, "%2526") ||
			(!isOuter && facts&(1<<hppEscAmp) != 0 && hasToken(rawV, "%26")) {
			if !sliceHasPrefixASCII(rawV, "http%3a") && !sliceHasPrefixASCII(rawV, "https%3a") &&
				!sliceHasPrefixASCII(rawV, "http://") && !sliceHasPrefixASCII(rawV, "https://") {
				baseK, _, _ := takeOperand(uk, '[')
				for pass := 0; pass < 2; pass++ {
					dv := uv
					if pass == 1 {
						dv = u2
					}
					if amp := findByte(dv, '&'); amp >= 0 && findByte(dv[amp+1:], '=') >= 0 {
						innerK, _, _ := takeOperand(dv[amp+1:], '=')
						if eqFoldASCII(innerK, string(baseK)) {
							return scalarProof{ClassHPP, "hpp_double_encoded_inner"}
						}
					}
				}
			}
		}

		if !isOuter && findByte(uk, '&') >= 0 {
			kA, restA, _ := takeOperand(uk, '&')
			kA, _, _ = takeOperand(kA, '=')
			kB, _, _ := takeOperand(restA, '&')
			kB, _, _ = takeOperand(kB, '=')
			if len(kA) > 0 && eqFoldASCII(kA, string(kB)) {
				return scalarProof{ClassHPP, "hpp_key_ampersand"}
			}
		}

		if cidx := findByte(uv, ','); cidx > 0 && findByte(uv[cidx+1:], ',') < 0 &&
			(eqFoldASCII(uk, "role") || eqFoldASCII(uk, "roles") || eqFoldASCII(uk, "user_role") || eqFoldASCII(uk, "access_level")) {
			if hppAuthorityConflict(uk, uv[:cidx], uv[cidx+1:]) {
				return scalarProof{ClassHPP, "hpp_comma_role"}
			}
		}

		// PHP $_GET/$_POST whitespace / dot canonicalization collision
		if len(ukDec) >= 1 && len(ukDec) <= 33 && (isASCIIAlphaByte(ukDec[0]) || ukDec[0] == '_') {
			phpValid := true
			for i := 1; i < len(ukDec); i++ {
				if !isIdentByteASCII(ukDec[i]) && ukDec[i] != '.' && ukDec[i] != ' ' {
					phpValid = false
					break
				}
			}
			if phpValid {
				cs := ukDec
				for len(cs) > 0 && (cs[0] == ' ' || cs[0] == '.') {
					cs = cs[1:]
				}
				for len(cs) > 0 && (cs[len(cs)-1] == ' ' || cs[len(cs)-1] == '.') {
					cs = cs[:len(cs)-1]
				}
				var cphpBuf [33]byte
				tLeft := ukDec
				for len(tLeft) > 0 && tLeft[0] == ' ' {
					tLeft = tLeft[1:]
				}
				for i := 0; i < len(tLeft); i++ {
					ch := tLeft[i]
					if ch == ' ' || ch == '.' {
						ch = '_'
					}
					cphpBuf[i] = ch
				}
				cphp := cphpBuf[:len(tLeft)]
				for pass := 0; pass < 2; pass++ {
					canon := cs
					if pass == 1 {
						if string(cphp) == string(cs) {
							break
						}
						canon = cphp
					}
					if len(canon) == 0 || len(canon) > 33 {
						continue
					}
					foundPHP := false
					for i := 0; i < nPHP; i++ {
						if phpSeen[i].clen == len(canon) && string(phpSeen[i].canon[:phpSeen[i].clen]) == string(canon) {
							foundPHP = true
							prevUK := decArena[phpSeen[i].uk.a:phpSeen[i].uk.b]
							prevUV := decArena[phpSeen[i].uv.a:phpSeen[i].uv.b]
							if string(prevUK) != string(ukDec) &&
								(findByte(ukDec, ' ') >= 0 || findByte(prevUK, ' ') >= 0 ||
									ukDec[len(ukDec)-1] == '.' || prevUK[len(prevUK)-1] == '.') &&
								string(prevUV) != string(uv) {
								return scalarProof{ClassHPP, "hpp_php_key_collision"}
							}
							break
						}
					}
					if !foundPHP && nPHP < len(phpSeen) {
						copy(phpSeen[nPHP].canon[:], canon)
						phpSeen[nPHP].clen = len(canon)
						phpSeen[nPHP].uk = p.ukDec
						phpSeen[nPHP].uv = p.uv
						nPHP++
					}
				}
			}
		}

		// Dotted key duplicate (<= 6 params)
		if nPairs <= 6 && isDottedKey(ukDec) {
			for i := 0; i < nDots; i++ {
				if string(decArena[dots[i].key.a:dots[i].key.b]) == string(ukDec) {
					if string(decArena[dots[i].val.a:dots[i].val.b]) != string(uv) {
						return scalarProof{ClassHPP, "hpp_dotted_duplicate"}
					}
				}
			}
			if nDots < len(dots) {
				dots[nDots] = dotEntry{key: p.ukDec, val: p.uv}
				nDots++
			}
		}

		root, subs, ok := parseBracketKey(ukDec)
		if !ok || len(root) > 33 {
			continue
		}
		rIdx := -1
		for i := 0; i < nRoots; i++ {
			if roots[i].elen == len(root) && string(roots[i].exact[:roots[i].elen]) == string(root) {
				rIdx = i
				break
			}
		}
		if rIdx < 0 {
			if nRoots >= len(roots) {
				continue
			}
			rIdx = nRoots
			copy(roots[rIdx].exact[:], root)
			roots[rIdx].elen = len(root)
			nRoots++
		}
		re := &roots[rIdx]
		if len(subs) == 0 {
			re.hasScalar = true
			if re.nScalars < len(re.scalars) {
				re.scalars[re.nScalars] = p.uv
				re.nScalars++
			}
			hppAddParentKind(&parents, &nParents, root, hppKindScalar)
		} else {
			var curBuf [48]byte
			curLen := copy(curBuf[:], root)
			remSub := subs
			totalSubs := 0
			tmp := subs
			for len(tmp) > 0 {
				rb := findByte(tmp[1:], ']')
				totalSubs++
				tmp = tmp[1+rb+1:]
			}
			subIdx := 0
			for len(remSub) > 0 {
				rb := findByte(remSub[1:], ']')
				sub := remSub[1 : 1+rb]
				remSub = remSub[1+rb+1:]
				if len(sub) == 0 {
					hppAddParentKind(&parents, &nParents, curBuf[:curLen], hppKindAppend)
					if totalSubs == 1 {
						re.hasArray = true
						if re.nAppends < len(re.appends) {
							re.appends[re.nAppends] = p.uv
							re.nAppends++
						}
					}
				} else if isDigitsOnly(sub) {
					hppAddParentKind(&parents, &nParents, curBuf[:curLen], hppKindExplicit)
					if totalSubs == 1 {
						re.hasArray = true
						if re.nAppends < len(re.appends) {
							re.appends[re.nAppends] = p.uv
							re.nAppends++
						}
					}
				} else {
					hppAddParentKind(&parents, &nParents, curBuf[:curLen], hppKindMember)
				}
				if curLen+2+len(sub) <= len(curBuf) {
					curBuf[curLen] = '['
					curLen++
					curLen += copy(curBuf[curLen:], sub)
					curBuf[curLen] = ']'
					curLen++
					if subIdx+1 == totalSubs {
						hppAddParentKind(&parents, &nParents, curBuf[:curLen], hppKindLeafScalar)
					}
				}
				subIdx++
			}
		}
	}

	// 3-way case + scalar + array matrix (preserves 2-way color[]=blue&Color[0]=red and role=viewer&Role=admin)
	for i := 0; i < nRoots; i++ {
		distinctCase := false
		anyScalar := roots[i].hasScalar
		anyArray := roots[i].hasArray
		ri := roots[i].exact[:roots[i].elen]
		for j := 0; j < nRoots; j++ {
			rj := roots[j].exact[:roots[j].elen]
			if i != j && eqFoldASCII(ri, string(rj)) {
				distinctCase = true
				anyScalar = anyScalar || roots[j].hasScalar
				anyArray = anyArray || roots[j].hasArray
				if roots[i].hasScalar && roots[j].hasScalar && !roots[i].hasArray && !roots[j].hasArray {
					vi := decArena[roots[i].scalars[0].a:roots[i].scalars[0].b]
					vj := decArena[roots[j].scalars[0].a:roots[j].scalars[0].b]
					if (eqFoldASCII(ri, "cmd") || eqFoldASCII(ri, "command") || eqFoldASCII(ri, "exec")) && hppAuthorityConflict(ri, vi, vj) {
						return scalarProof{ClassHPP, "hpp_case_command_conflict"}
					}
					if (eqFoldASCII(ri, "id") || eqFoldASCII(ri, "uid") || eqFoldASCII(ri, "user_id") || eqFoldASCII(ri, "account_id")) && string(vi) != string(vj) {
						return scalarProof{ClassHPP, "hpp_case_primary_key_conflict"}
					}
				}
			}
		}
		if distinctCase && anyScalar && anyArray {
			return scalarProof{ClassHPP, "hpp_case_array_conflict"}
		}
	}

	if hasOverrideVerb && hasPrivSibling {
		return scalarProof{ClassHTTPSmuggling, "method_override_privilege"}
	}

	for i := 0; i < nParents; i++ {
		k := parents[i].kinds
		if k&(hppKindMember|hppKindAppend) == (hppKindMember | hppKindAppend) {
			return scalarProof{ClassHPP, "hpp_member_append_conflict"}
		}
		if k&(hppKindScalar|hppKindMember) == (hppKindScalar | hppKindMember) {
			return scalarProof{ClassHPP, "hpp_scalar_member_conflict"}
		}
		if k&(hppKindLeafScalar|hppKindExplicit) == (hppKindLeafScalar|hppKindExplicit) &&
			!parentEndsWithNumericIndex(parents[i].path[:parents[i].plen]) {
			return scalarProof{ClassHPP, "hpp_scalar_explicit_conflict"}
		}
		if k&(hppKindScalar|hppKindAppend|hppKindExplicit) == (hppKindScalar|hppKindAppend|hppKindExplicit) && hasPrivSibling {
			return scalarProof{ClassHPP, "hpp_container_privilege"}
		}
	}

	for i := 0; i < nRoots; i++ {
		r := &roots[i]
		rExact := r.exact[:r.elen]
		var pKinds uint8
		for pk := 0; pk < nParents; pk++ {
			if parents[pk].plen == len(rExact) && string(parents[pk].path[:parents[pk].plen]) == string(rExact) {
				pKinds = parents[pk].kinds
				break
			}
		}
		if r.nScalars >= 2 && pKinds == hppKindScalar {
			v0 := decArena[r.scalars[0].a:r.scalars[0].b]
			for j := 1; j < r.nScalars; j++ {
				vj := decArena[r.scalars[j].a:r.scalars[j].b]
				if (allowFullScalarAuthority || findByte(v0, '.') >= 0 || findByte(vj, '.') >= 0 ||
					(len(v0) > 0 && v0[0] == '-') || (len(vj) > 0 && vj[0] == '-')) && hppAuthorityConflict(rExact, v0, vj) {
					return scalarProof{ClassHPP, "hpp_scalar_authority"}
				}
				if (eqFoldASCII(rExact, "user_id") || eqFoldASCII(rExact, "account_id") || eqFoldASCII(rExact, "account")) &&
					isDigitsOnly(v0) && isDigitsOnly(vj) && string(v0) != string(vj) {
					return scalarProof{ClassHPP, "hpp_principal_id_conflict"}
				}
			}
		}
		if eqFoldASCII(rExact, "user") && r.nScalars >= 2 && pKinds == hppKindScalar {
			hasSuper, hasNonHigh := false, false
			for j := 0; j < r.nScalars; j++ {
				vj := decArena[r.scalars[j].a:r.scalars[j].b]
				if isSuperuserPrincipal(vj) {
					hasSuper = true
				} else if len(vj) > 0 && !isHighRoleVal(vj) {
					hasNonHigh = true
				}
			}
			if hasSuper && hasNonHigh {
				return scalarProof{ClassHPP, "hpp_user_principal_conflict"}
			}
		}
		if (eqFoldASCII(rExact, "id") || eqFoldASCII(rExact, "ids")) && (r.nScalars+r.nAppends) >= 2 {
			hasNum, hasPrivID := false, false
			for j := 0; j < r.nScalars; j++ {
				vj := decArena[r.scalars[j].a:r.scalars[j].b]
				if isDigitsOrCommaDigits(vj) {
					hasNum = true
				} else if eqFoldASCII(vj, "admin") || eqFoldASCII(vj, "superuser") || eqFoldASCII(vj, "root") {
					hasPrivID = true
				}
			}
			for j := 0; j < r.nAppends; j++ {
				vj := decArena[r.appends[j].a:r.appends[j].b]
				if isDigitsOnly(vj) {
					hasNum = true
				} else if eqFoldASCII(vj, "admin") || eqFoldASCII(vj, "superuser") || eqFoldASCII(vj, "root") {
					hasPrivID = true
				}
			}
			if hasNum && hasPrivID {
				return scalarProof{ClassHPP, "hpp_id_privilege_conflict"}
			}
		}
		if !r.hasScalar && r.nAppends >= 2 {
			v0 := decArena[r.appends[0].a:r.appends[0].b]
			for j := 1; j < r.nAppends; j++ {
				vj := decArena[r.appends[j].a:r.appends[j].b]
				if hppAuthorityConflict(rExact, v0, vj) {
					return scalarProof{ClassHPP, "hpp_array_authority"}
				}
			}
		}
		if r.hasScalar && r.hasArray &&
			(eqFoldASCII(rExact, "price") || eqFoldASCII(rExact, "unit_price") || eqFoldASCII(rExact, "amount") || eqFoldASCII(rExact, "cmd")) {
			for j := 0; j < r.nScalars; j++ {
				vj := decArena[r.scalars[j].a:r.scalars[j].b]
				for k := 0; k < r.nAppends; k++ {
					vk := decArena[r.appends[k].a:r.appends[k].b]
					if hppAuthorityConflict(rExact, vj, vk) {
						return scalarProof{ClassHPP, "hpp_mixed_authority"}
					}
				}
			}
		}
	}

	// Only a repeated base with distinct raw values can qualify. Compute
	// each base once, preserving the outer vs decoded key distinction.
	// Visit groups in first-seen order to keep the original proof priority.
	var bases [len(pairs)][]byte
	for i := 0; i < nPairs; i++ {
		k := pairs[i].uk
		bases[i], _, _ = takeOperand(decArena[k.a:k.b], '[')
	}
	for i := 0; i+1 < nPairs; i++ {
		if len(bases[i]) == 0 {
			continue
		}
		first := pairs[i].rawV
		members := uint32(1) << i
		distinct := false
		for j := i + 1; j < nPairs; j++ {
			if string(bases[i]) != string(bases[j]) {
				continue
			}
			bases[j] = nil
			members |= 1 << j
			v := pairs[j].rawV
			distinct = distinct || string(decArena[first.a:first.b]) != string(decArena[v.a:v.b])
		}
		if !distinct {
			continue
		}
		var unionOnly, selectOnly, shell bool
		for ; members != 0; members &= members - 1 {
			p := &pairs[bits.TrailingZeros32(members)]
			wire := decArena[p.rawV.a:p.rawV.b]
			value := decArena[p.u2.a:p.u2.b]
			if hasToken(wire, "%00") || findByte(wire, 0) >= 0 || findByte(value, 0) >= 0 {
				return scalarProof{ClassHPP, "hpp_duplicate_nul"}
			}
			u, s := hasToken(value, "union"), hasToken(value, "select")
			unionOnly = unionOnly || u && !s
			selectOnly = selectOnly || s && !u
			shell = shell || isHPPShellSplitFrag(value)
		}
		if unionOnly && selectOnly {
			return scalarProof{ClassHPP, "hpp_split_sql"}
		}
		if shell {
			return scalarProof{ClassHPP, "hpp_split_command"}
		}
	}
	return scalarProof{}
}

func isHPPShellSplitFrag(d []byte) bool {
	t := trimLeftWS(d)
	if len(t) < 4 {
		return false
	}
	startsOp := t[0] == ';' || t[0] == '|' || t[0] == '`' ||
		(len(t) > 1 && ((t[0] == '&' && t[1] == '&') || (t[0] == '$' && t[1] == '(')))
	if !startsOp {
		return false
	}
	return hasToken(t, "curl ") || hasToken(t, "wget ") || hasToken(t, "|sh") || hasToken(t, "/bin/")
}

func parentEndsWithNumericIndex(path []byte) bool {
	if len(path) < 3 || path[len(path)-1] != ']' {
		return false
	}
	lb := findLastByte(path, '[')
	if lb < 0 || lb+1 >= len(path)-1 {
		return false
	}
	return isDigitsOnly(path[lb+1 : len(path)-1])
}

func hppSemicolonListProof(s []byte) scalarProof {
	if !(isASCIIAlphaByte(s[0]) || s[0] == '_' || s[0] == '%') ||
		((findByte(s, ' ') >= 0 || findByte(s, '\t') >= 0) && findByte(s, 0) < 0 && (findByte(s, '%') < 0 || !hasToken(s, "%00"))) {
		return scalarProof{}
	}
	type seenKV struct {
		baseLow [33]byte
		blen    int
		uv      []byte
	}
	var seen [24]seenKV
	var decArena [2 * maxProofBytes]byte
	used := 0
	nSeen := 0
	segs := 0
	hit := false
	rem := s
	for len(rem) > 0 {
		// Split on earliest '&' or ';'
		aIdx := findByte(rem, '&')
		sIdx := findByte(rem, ';')
		cut := -1
		if aIdx >= 0 && (sIdx < 0 || aIdx < sIdx) {
			cut = aIdx
		} else if sIdx >= 0 {
			cut = sIdx
		}
		var seg []byte
		if cut >= 0 {
			seg, rem = rem[:cut], rem[cut+1:]
		} else {
			seg, rem = rem, nil
		}
		if len(seg) == 0 {
			continue
		}
		if (seg[0] == 0 || sliceHasPrefixASCII(seg, "%00")) && segs >= 1 {
			return scalarProof{ClassHPP, "hpp_semicolon_nul_trunc"}
		}
		k, v, hasEq := takeOperand(seg, '=')
		if !hasEq || len(v) == 0 || len(v) > 128 {
			return scalarProof{}
		}
		if hasToken(v, "%00") || findByte(v, 0) >= 0 {
			return scalarProof{ClassHPP, "hpp_semicolon_nul_trunc"}
		}
		for _, c := range v {
			if c <= 0x20 {
				return scalarProof{}
			}
		}
		if used+len(k)+len(v) > len(decArena) {
			return scalarProof{}
		}
		uk := urlUnquoteLoose(k, false, decArena[used:used])
		used += len(uk)
		root, _, ok := parseBracketKey(uk)
		if !ok {
			return scalarProof{}
		}
		uv := urlUnquoteLoose(v, true, decArena[used:used])
		used += len(uv)

		var lowKey [33]byte
		for i := 0; i < len(root); i++ {
			lowKey[i] = asciiLowerLUT[root[i]]
		}
		kl := lowKey[:len(root)]
		foundKey := false
		for i := 0; i < nSeen; i++ {
			if seen[i].blen == len(kl) && string(seen[i].baseLow[:seen[i].blen]) == string(kl) {
				foundKey = true
				if string(seen[i].uv) != string(uv) {
					hit = true
				}
			}
		}
		if !foundKey && nSeen < len(seen) {
			copy(seen[nSeen].baseLow[:], kl)
			seen[nSeen].blen = len(kl)
			seen[nSeen].uv = uv
			nSeen++
		}
		if (eqFoldASCII(kl, "admin") || eqFoldASCII(kl, "is_admin") || eqFoldASCII(kl, "isadmin")) && isBoolTrueVal(uv) {
			hit = true
		}
		if eqFoldASCII(kl, "role") && isHighRoleVal(uv) {
			hit = true
		}
		if sliceHasPrefixASCII(uv, "http://127.") || sliceHasPrefixASCII(uv, "http://localhost") ||
			sliceHasPrefixASCII(uv, "http://169.254.") || sliceHasPrefixASCII(uv, "http://0.0.0.0") {
			hit = true
		}
		segs++
	}
	if segs >= 2 && hit {
		return scalarProof{ClassHPP, "hpp_semicolon_parameter"}
	}
	return scalarProof{}
}

func isB64URLByte(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
}

func decodeB64URLStrict(src, dst []byte) ([]byte, bool) {
	if len(src) == 0 || len(src)%4 == 1 {
		return nil, false
	}
	for _, c := range src {
		if !isB64URLByte(c) {
			return nil, false
		}
	}
	need := base64.RawURLEncoding.DecodedLen(len(src))
	if need > len(dst) {
		return nil, false
	}
	n, err := base64.RawURLEncoding.Decode(dst, src)
	if err != nil {
		return nil, false
	}
	return dst[:n], true
}

func decodeB64URLLenient(src, dst []byte) []byte {
	if len(src)%4 == 1 {
		src = src[:len(src)-1]
	}
	if len(src) == 0 {
		return nil
	}
	need := base64.RawURLEncoding.DecodedLen(len(src))
	if need > len(dst) {
		return nil
	}
	n, _ := base64.RawURLEncoding.Decode(dst, src)
	return dst[:n]
}

func isJWTBoundaryAfter(c byte) bool {
	return c <= ' ' || c == '"' || c == '\'' || c == '&' || c == ',' || c == '}' || c == ']' || c == ';'
}

func isJWSSigningAlgName(alg []byte) bool {
	if eqFoldASCII(alg, "eddsa") {
		return true
	}
	if len(alg) != 5 {
		return false
	}
	p0, p1 := asciiLowerLUT[alg[0]], asciiLowerLUT[alg[1]]
	if !((p0 == 'h' && p1 == 's') || (p0 == 'r' && p1 == 's') || (p0 == 'e' && p1 == 's') || (p0 == 'p' && p1 == 's')) {
		return false
	}
	s := string(alg[2:])
	return s == "256" || s == "384" || s == "512"
}

func hasFarFutureJWTExp(claims []byte) bool {
	idx := seekToken(claims, `"exp"`)
	if idx < 0 {
		return false
	}
	rest := trimLeftWS(claims[idx+5:])
	if len(rest) == 0 || rest[0] != ':' {
		return false
	}
	rest = trimLeftWS(rest[1:])
	var v uint64
	digits := 0
	for digits < len(rest) && digits < 16 && jsonDigit(rest[digits]) {
		v = v*10 + uint64(rest[digits]-'0')
		digits++
	}
	return digits >= 10 && v >= 2500000000
}

func hasPrivilegedClaimsSlice(claims []byte) bool {
	for _, pat := range [...]string{`"admin"`, `"root"`, `"superuser"`, `"system"`, `"role":"admin"`, `"is_admin":true`} {
		if hasToken(claims, pat) {
			return true
		}
	}
	return false
}

func hasKidInjectionToken(kid []byte) bool {
	for _, pat := range [...]string{"../", `..\`, "/dev/null", "/proc/", "/etc/", "' union ", `" union `, "|", ";"} {
		if hasToken(kid, pat) {
			return true
		}
	}
	return false
}

func extractFlatJSONStringField(obj []byte, field string, dst []byte) ([]byte, bool, bool) {
	// Returns (value, found, nonStringType)
	if len(obj) < 2 || obj[0] != '{' {
		return nil, false, false
	}
	i := 1
	for i < len(obj) {
		for i < len(obj) && (obj[i] <= ' ' || obj[i] == ',') {
			i++
		}
		if i >= len(obj) || obj[i] == '}' {
			break
		}
		if obj[i] != '"' {
			return nil, false, false
		}
		kStart := i + 1
		i++
		for i < len(obj) && obj[i] != '"' {
			if obj[i] == '\\' && i+1 < len(obj) {
				i += 2
				continue
			}
			i++
		}
		if i >= len(obj) {
			return nil, false, false
		}
		key := obj[kStart:i]
		i++
		for i < len(obj) && obj[i] <= ' ' {
			i++
		}
		if i >= len(obj) || obj[i] != ':' {
			return nil, false, false
		}
		i++
		for i < len(obj) && obj[i] <= ' ' {
			i++
		}
		if i >= len(obj) {
			return nil, false, false
		}
		matchKey := string(key) == field
		if obj[i] == '"' {
			vStart := i + 1
			i++
			for i < len(obj) && obj[i] != '"' {
				if obj[i] == '\\' && i+1 < len(obj) {
					i += 2
					continue
				}
				i++
			}
			if i >= len(obj) {
				return nil, false, false
			}
			rawVal := obj[vStart:i]
			i++
			if matchKey {
				if findByte(rawVal, '\\') >= 0 && len(rawVal) <= len(dst) {
					n, _ := unescapeJSONIntoStackBufMasked(rawVal, dst)
					return dst[:n], true, false
				}
				return rawVal, true, false
			}
		} else {
			if matchKey {
				return nil, true, true
			}
			depth := 0
			for i < len(obj) {
				c := obj[i]
				if c == '"' {
					i++
					for i < len(obj) && obj[i] != '"' {
						if obj[i] == '\\' && i+1 < len(obj) {
							i += 2
							continue
						}
						i++
					}
				} else if c == '{' || c == '[' {
					depth++
				} else if c == '}' || c == ']' {
					if depth == 0 {
						break
					}
					depth--
				} else if c == ',' && depth == 0 {
					break
				}
				i++
			}
		}
	}
	return nil, false, false
}

func jwtScalarTamperProof(data, fieldName []byte) scalarProof {
	// 1. Standard eyJ...eyJ...sig JWS scan
	for off := 0; off+12 < len(data); {
		rel := findByte(data[off+2:], 'J')
		if rel < 0 {
			break
		}
		i := off + rel
		off = i + 1
		if i+12 >= len(data) || data[i] != 'e' || data[i+1] != 'y' {
			continue
		}
		if i > 0 && isB64URLByte(data[i-1]) {
			continue
		}
		j := i + 3
		for j < len(data) && j-i <= 515 && isB64URLByte(data[j]) {
			j++
		}
		if j-i < 8 || j+5 >= len(data) || data[j] != '.' || data[j+1] != 'e' || data[j+2] != 'y' || data[j+3] != 'J' {
			continue
		}
		cStart := j + 1
		k := cStart + 3
		for k < len(data) && k-cStart <= 1027 && isB64URLByte(data[k]) {
			k++
		}
		if k-cStart < 7 || k >= len(data) || data[k] != '.' {
			continue
		}
		sStart := k + 1
		e := sStart
		for e < len(data) && e-sStart <= 512 && isB64URLByte(data[e]) {
			e++
		}
		if e < len(data) && !isJWTBoundaryAfter(data[e]) {
			continue
		}
		var hBuf [512]byte
		hRaw := decodeB64URLLenient(data[i:j], hBuf[:])
		if len(hRaw) < 8 || hRaw[0] != '{' {
			continue
		}
		var uAlg, uKid, uJku, uX5u [256]byte
		alg, _, badAlg := extractFlatJSONStringField(hRaw, "alg", uAlg[:])
		kid, _, badKid := extractFlatJSONStringField(hRaw, "kid", uKid[:])
		jku, _, badJku := extractFlatJSONStringField(hRaw, "jku", uJku[:])
		x5u, _, badX5u := extractFlatJSONStringField(hRaw, "x5u", uX5u[:])
		if badAlg || badKid || badJku || badX5u {
			continue
		}
		if len(kid) > 0 && hasKidInjectionToken(kid) {
			return scalarProof{ClassAuthTamper, "jwt_kid_header_injection"}
		}
		if sliceHasPrefixASCII(jku, "http://") || sliceHasPrefixASCII(x5u, "http://") {
			return scalarProof{ClassAuthTamper, "jwt_remote_key_url_injection"}
		}
		var cBuf [1024]byte
		cRaw := decodeB64URLLenient(data[cStart:k], cBuf[:])
		hasPriv := hasPrivilegedClaimsSlice(cRaw)
		algTrim := trimScalar(alg)
		sig := data[sStart:e]
		if eqFoldASCII(algTrim, "none") {
			allowedField := len(fieldName) == 0 || eqFoldASCII(fieldName, "authorization") ||
				eqFoldASCII(fieldName, "proxy-authorization") || eqFoldASCII(fieldName, "x-auth-token") ||
				eqFoldASCII(fieldName, "access_token") || eqFoldASCII(fieldName, "id_token") ||
				eqFoldASCII(fieldName, "refresh_token") || eqFoldASCII(fieldName, "token") ||
				eqFoldASCII(fieldName, "jwt") || eqFoldASCII(fieldName, "auth_token")
			hasBearer := i >= 7 && hasToken(data[:i], "bearer ")
			if allowedField || hasPriv || string(alg) != "none" || len(sig) > 0 || hasBearer || hasFarFutureJWTExp(cRaw) {
				return scalarProof{ClassAuthTamper, "jwt_alg_none_bypass"}
			}
		} else if isJWSSigningAlgName(algTrim) && len(sig) == 0 && hasPriv {
			return scalarProof{ClassAuthTamper, "jwt_empty_signature"}
		}
	}

	// 2. Unencoded raw JSON JOSE header before .eyJ...
	if findByte(data[:min(len(data), 513)], '}') > 8 {
		if idx := seekToken(data, "}.eyj"); idx > 8 && idx <= 512 && idx+5 < len(data) && data[idx+4] == 'J' {
			openIdx := findLastByte(data[:idx], '{')
			if openIdx >= 0 {
				var uKid [256]byte
				kid, _, badKid := extractFlatJSONStringField(data[openIdx:idx+1], "kid", uKid[:])
				if !badKid && len(kid) > 0 && hasKidInjectionToken(kid) {
					return scalarProof{ClassAuthTamper, "jwt_kid_header_injection"}
				}
			}
		}
	}
	// 3. Unencoded decomposed JOSE representation: header={...alg:none...} payload={...} signature=''
	if hasToken(data, "header={") && hasToken(data, "payload={") && hasToken(data, "signature=") &&
		(hasToken(data, "'alg':'none'") || hasToken(data, `"alg":"none"`)) {
		return scalarProof{ClassAuthTamper, "jwt_unencoded_alg_none"}
	}
	return scalarProof{}
}

func nonCanonicalAlgNoneOrForgedJWT(data []byte) bool {
	if sliceHasPrefixASCII(trimScalar(data), "bearer ") {
		return true
	}
	for i := 0; i+12 < len(data); i++ {
		if data[i] != 'e' || data[i+1] != 'y' || data[i+2] != 'J' {
			continue
		}
		if i > 0 && isB64URLByte(data[i-1]) {
			continue
		}
		j := i + 3
		for j < len(data) && j-i <= 515 && isB64URLByte(data[j]) {
			j++
		}
		if j-i < 8 || j+5 >= len(data) || data[j] != '.' || data[j+1] != 'e' || data[j+2] != 'y' || data[j+3] != 'J' {
			continue
		}
		cStart := j + 1
		k := cStart + 3
		for k < len(data) && k-cStart <= 1027 && isB64URLByte(data[k]) {
			k++
		}
		if k-cStart < 7 || k >= len(data) || data[k] != '.' {
			continue
		}
		sStart := k + 1
		e := sStart
		for e < len(data) && e-sStart <= 512 && isB64URLByte(data[e]) {
			e++
		}
		if e < len(data) && !isJWTBoundaryAfter(data[e]) {
			continue
		}
		var hBuf [512]byte
		hRaw := decodeB64URLLenient(data[i:j], hBuf[:])
		if len(hRaw) < 8 || hRaw[0] != '{' {
			continue
		}
		var uAlg [64]byte
		alg, ok, bad := extractFlatJSONStringField(hRaw, "alg", uAlg[:])
		if !ok || bad {
			continue
		}
		if eqFoldASCII(trimScalar(alg), "none") {
			if string(alg) != "none" || e > sStart {
				return true
			}
			var cBuf [1024]byte
			cRaw := decodeB64URLLenient(data[cStart:k], cBuf[:])
			if hasFarFutureJWTExp(cRaw) {
				return true
			}
		}
	}
	return false
}

func hppScalarProof(val []byte) scalarProof {
	return hppNamedScalarProof(nil, val)
}

func hppNamedScalarProof(fieldName, val []byte) scalarProof {
	if eqFoldASCII(fieldName, "markdown") {
		return jwtScalarTamperProof(val, fieldName)
	}
	return hppNamedScalarMasked(fieldName, val, nil)
}

func hppNamedScalarMasked(fieldName, val []byte, m *[4]uint64) scalarProof {
	return hppScalarTokens(fieldName, val, m, unknownScalarFacts)
}

func hppScalarTokens(fieldName, val []byte, m *[4]uint64, shared scalarFacts) scalarProof {
	if m == nil ||
		(maskLetter(m, 'j') && maskHas(m, '.') && maskLetter(m, 'e') && maskLetter(m, 'y')) ||
		(maskHas(m, '}') && m[0]&(1<<'\''|1<<'"') != 0 && jwtDecomposedHeader.possible(m) && jwtDecomposedSig.possible(m)) {
		if p := jwtScalarTamperProof(val, fieldName); p.family != "" {
			return p
		}
	}
	percent := m == nil || maskHas(m, '%')
	// Escaped lists contain %26 or %2526. An unescaped assignment
	// can also carry a comma through a single URL decode.
	if m == nil || shared&(1<<hppEscAmp|1<<hppDoubleAmp) != 0 && percent && maskHas(m, '2') && maskHas(m, '6') ||
		maskHas(m, '=') && (m[0]&(1<<'&'|1<<';'|1<<',') != 0 || percent && maskHas(m, '2') && maskLetter(m, 'c')) {
		if m != nil && m[0]&(1<<'%'|1<<'\r'|1<<'\n') == 0 {
			tv := trimScalar(val)
			if len(tv) >= 5 && len(tv) <= maxProofBytes && !maskHas(m, '<') &&
				(isASCIIAlphaByte(tv[0]) || tv[0] == '_' || tv[0] == '?' || tv[0] == '+' || tv[0] == '.') {
				if eq := findByte(tv[:min(len(tv), 49)], '='); eq > 0 &&
					(m[0]&(1<<'&'|1<<';') == 0 && eq <= 16 ||
						m[0]&(1<<'&'|1<<';') != 0 && (maskHas(m, 0) || findByte(tv[eq+1:], '=') >= 0)) {
					var facts uint64 = 1 << hppEq
					if maskHas(m, '&') {
						facts |= 1 << hppAmp
					}
					if maskHas(m, ';') {
						facts |= 1 << hppSemi
					}
					if maskHas(m, ',') {
						facts |= 1 << hppComma
					}
					if p := hppListWithFacts(tv, false, facts, false, false); p.family != "" {
						return p
					}
				}
			}
		} else if m != nil && m[0]&(1<<'&'|1<<';') == 0 && !(maskHas(m, '2') && maskHas(m, '6')) {
			// Comma-only authority candidate with '%': key before '=' is an unescaped authority identifier (<=14 chars).
			tv := trimScalar(val)
			if len(tv) >= 5 && len(tv) <= maxProofBytes && !maskHas(m, '<') &&
				(isASCIIAlphaByte(tv[0]) || tv[0] == '_' || tv[0] == '?') &&
				findByte(tv[:min(len(tv), 16)], '=') > 0 {
				if p, _ := hppRecordProofTokens(val, false, false, m, shared); p.family != "" {
					return p
				}
			}
		} else if p, _ := hppRecordProofTokens(val, false, false, m, shared); p.family != "" {
			return p
		}
	}
	if m == nil || maskHas(m, '\n') {
		if p := embeddedHTTPProtocolOrHeaderProof(val); p.family != "" {
			return p
		}
	} else if len(val) >= 12 && (maskHas(m, ':') || m[0]&(1<<' '|1<<'/') == 1<<' '|1<<'/') {
		// Without a line break, only the single-line grammar applies.
		// A fence veto matters only if it has a positive to suppress.
		if p := singleLineHeaderSpoofProof(trimScalar(val)); p.family != "" && !hasFenceMarkers(val) {
			return p
		}
	}
	if percent && len(val) <= maxProofBytes && shared.has(sfLF) && (m == nil || maskHas(m, '0') && maskLetter(m, 'a')) && (shared.exact() || hasPercent0A(val)) {
		cand := val
		if eq := findByte(val[:min(len(val), 16)], '='); eq > 0 && findByte(val[:eq], '%') < 0 {
			cand = val[eq+1:]
		}
		var ubuf [maxProofBytes]byte
		uval := urlUnquoteLoose(cand, true, ubuf[:0])
		if p := embeddedHTTPProtocolOrHeaderProof(uval); p.family != "" {
			return p
		}
	}
	if percent && len(val) >= 6 && len(val) <= maxProofBytes &&
		(m == nil || maskHas(m, '=') && m[0]&(1<<'&'|1<<'\n') == 0) &&
		(isASCIIAlphaByte(val[0]) || val[0] == '_') {
		if eq := findByte(val[:min(len(val), 24)], '='); eq > 0 && isHPPIdent(val[:eq]) &&
			(m != nil || findByte(val, '&') < 0 && findByte(val, '\n') < 0) && findByte(val[eq+1:], '%') >= 0 {
			var ubuf [maxProofBytes]byte
			uval := trimScalar(urlUnquoteLoose(val[eq+1:], true, ubuf[:0]))
			if len(uval) >= 8 && uval[0] == '{' {
				if jp := structuredArgument(uval); jp.family != "" {
					return jp
				}
				if jp := jsonParserDifferential(uval, true); jp.family != "" {
					return jp
				}
				if findByte(uval, '%') < 0 && hasDuplicateTypedJSONKey(uval) {
					return scalarProof{ClassJSONParser, "duplicate_json_member"}
				}
			}
			if ep := embeddedHTTPProtocolOrHeaderProof(uval); ep.family != "" {
				return ep
			}
		}
	}
	tVal := trimScalar(val)
	if len(tVal) >= 8 && len(tVal) <= 9 && !eqFoldASCII(fieldName, "protocol") &&
		(eqFoldASCII(tVal, "http/0.9") || eqFoldASCII(tVal, "http/1.0") || eqFoldASCII(tVal, "http/1.2") || eqFoldASCII(tVal, "http/2.0")) {
		return scalarProof{ClassHPP, "http_version_token_probe"}
	}
	if len(tVal) >= 6 && tVal[0] == '/' {
		if hasToken(tVal, ";admin=true") || hasToken(tVal, ";admin=1") {
			return scalarProof{ClassHPP, "path_matrix_privilege"}
		}
		if isAdminPathNormalizationProbe(tVal) {
			return scalarProof{ClassAuthTamper, "path_normalization_bypass"}
		}
	}
	if shared.has(sfDisposition) && (m == nil || maskHas(m, ';') && uploadDisposition.possible(m)) && hasToken(val, "content-disposition:") && hasToken(val, "form-data;") {
		if p := multipartDuplicateAuthorityProof(val); p.family != "" {
			return p
		}
	}
	return scalarProof{}
}

func isAdminPathNormalizationProbe(p []byte) bool {
	if len(p) < 6 || len(p) > 64 || p[0] != '/' || findByte(p, ' ') >= 0 || findByte(p, ':') >= 0 {
		return false
	}
	hasAdminBound := func(rest []byte) bool {
		if len(rest) == 0 {
			return true
		}
		switch rest[0] {
		case '/', ';', '?', '.', '%', 0:
			return true
		}
		return false
	}
	for _, pre := range [...]string{"/.;/admin", "/..;/admin", "/;/admin", "//admin", "/./admin"} {
		if sliceHasPrefixASCII(p, pre) && hasAdminBound(p[len(pre):]) {
			return true
		}
	}
	if sliceHasPrefixASCII(p, "/admin") {
		rest := p[6:]
		if (len(rest) == 0 || rest[0] == '/') && string(p[:6]) != "/admin" {
			return true
		}
		if len(rest) > 0 {
			if string(rest) == "/." || sliceHasPrefixASCII(rest, "/./") ||
				rest[0] == ';' || rest[0] == 0 ||
				sliceHasPrefixASCII(rest, "%00") || sliceHasPrefixASCII(rest, "%ef%bc%8f") ||
				(len(rest) >= 3 && rest[0] == 0xef && rest[1] == 0xbc && rest[2] == 0x8f) {
				return true
			}
		}
	}
	return false
}

func multipartDuplicateAuthorityProof(body []byte) scalarProof {
	type mpField struct {
		name  []byte
		first []byte
	}
	var fields [16]mpField
	nFields := 0
	rem := body
	for len(rem) > 0 {
		idx := seekToken(rem, "content-disposition:")
		if idx < 0 {
			break
		}
		rem = rem[idx+20:]
		line, afterLine, ok := takeOperand(rem, '\n')
		if !ok {
			break
		}
		nIdx := seekToken(line, `name="`)
		if nIdx < 0 || findByte(line, ';') < 0 || hasToken(line, "filename=") {
			rem = afterLine
			continue
		}
		nRest := line[nIdx+6:]
		qEnd := findByte(nRest, '"')
		if qEnd <= 0 {
			rem = afterLine
			continue
		}
		fname := nRest[:qEnd]
		// Expect blank line before value
		blankLine, valStart, ok2 := takeOperand(afterLine, '\n')
		if !ok2 || len(trimScalar(blankLine)) != 0 {
			rem = afterLine
			continue
		}
		valLine, nextRem, _ := takeOperand(valStart, '\n')
		fval := trimScalar(valLine)
		rem = nextRem

		matched := false
		for i := 0; i < nFields; i++ {
			if string(fields[i].name) == string(fname) {
				matched = true
				if hppAuthorityConflict(fname, fields[i].first, fval) {
					return scalarProof{ClassHPP, "multipart_duplicate_authority"}
				}
			}
		}
		if !matched && nFields < len(fields) {
			fields[nFields] = mpField{name: fname, first: fval}
			nFields++
		}
	}
	return scalarProof{}
}

func isForbiddenTrailerNameBytes(tk []byte) bool {
	return eqFoldASCII(tk, "content-length") || eqFoldASCII(tk, "transfer-encoding") ||
		eqFoldASCII(tk, "host") || eqFoldASCII(tk, "authorization") || eqFoldASCII(tk, "proxy-authorization") ||
		eqFoldASCII(tk, "cookie") || eqFoldASCII(tk, "set-cookie") || eqFoldASCII(tk, "content-type") ||
		eqFoldASCII(tk, "content-encoding") || eqFoldASCII(tk, "trailer") || eqFoldASCII(tk, "te") ||
		eqFoldASCII(tk, "x-forwarded-for") || eqFoldASCII(tk, "x-real-ip") || eqFoldASCII(tk, "x-original-url") ||
		eqFoldASCII(tk, "x-rewrite-url") || eqFoldASCII(tk, "x-override-url") || eqFoldASCII(tk, "x-admin") ||
		eqFoldASCII(tk, "x-role") || eqFoldASCII(tk, "x-user") || eqFoldASCII(tk, "x-http-method-override") ||
		eqFoldASCII(tk, "x-forwarded-host")
}

func isKnownRecordHTTPMethod(m []byte) bool {
	return isStandardHTTPMethodOverride(m) || eqFoldASCII(m, "connect") || eqFoldASCII(m, "trace") ||
		eqFoldASCII(m, "track") || eqFoldASCII(m, "pri") || eqFoldASCII(m, "debug")
}

func isSimpleRecordHeaderName(b []byte) bool {
	if len(b) == 0 || len(b) > 64 {
		return false
	}
	if b[0] == ':' {
		b = b[1:]
		if len(b) == 0 {
			return false
		}
	}
	for _, c := range b {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func hasSmuggledRequestOrRedirectInBody(body []byte) bool {
	rem := body
	for lines := 0; len(rem) > 0 && lines < 48; lines++ {
		ln, tail, hasNL := takeOperand(rem, '\n')
		if len(ln) > 0 && ln[len(ln)-1] == '\r' {
			ln = ln[:len(ln)-1]
		}
		if checkSmuggledLineCandidate(ln, tail) {
			return true
		}
		if !hasNL {
			break
		}
		rem = tail
	}
	return false
}

func checkSmuggledLineCandidate(ln, afterLine []byte) bool {
	if len(ln) < 12 {
		return false
	}
	// HTTP/1.x 301/302/307/308 redirect response splitting (never 200 OK!)
	if (sliceHasPrefixASCII(ln, "http/1.1 30") || sliceHasPrefixASCII(ln, "http/1.0 30")) &&
		len(ln) >= 12 && (ln[11] == '1' || ln[11] == '2' || ln[11] == '7' || ln[11] == '8') {
		nextLn, _, _ := takeOperand(afterLine, '\n')
		if sliceHasPrefixASCII(trimLeftWS(nextLn), "location:") {
			return true
		}
	}
	cand := ln
	if (cand[0] == 'G' || cand[0] == 'g') && len(cand) > 4 && sliceHasPrefixASCII(cand[1:], "get ") {
		cand = cand[1:]
	}
	sp1 := findByte(cand, ' ')
	if sp1 < 3 || sp1 > 8 || !isKnownRecordHTTPMethod(cand[:sp1]) {
		return false
	}
	// Require uppercase method in embedded smuggled line
	for i := 0; i < sp1; i++ {
		if cand[i] < 'A' || cand[i] > 'Z' {
			return false
		}
	}
	rest := cand[sp1+1:]
	if len(rest) < 8 {
		return false
	}
	validTarget := rest[0] == '/' || rest[0] == '*' || sliceHasPrefixASCII(rest, "http://") || sliceHasPrefixASCII(rest, "https://")
	if !validTarget {
		// authority-form host:port for CONNECT
		sp2 := findByte(rest, ' ')
		if sp2 > 3 {
			if c := findByte(rest[:sp2], ':'); c > 0 && isDigitsOnly(rest[c+1:sp2]) {
				validTarget = true
			}
		}
	}
	if !validTarget {
		return false
	}
	spLast := findLastByte(rest, ' ')
	if spLast <= 0 || !sliceHasPrefixASCII(rest[spLast+1:], "http/") {
		return false
	}
	ver := rest[spLast+1+5:]
	if len(ver) == 0 || len(ver) > 5 {
		return false
	}
	for _, c := range ver {
		if !jsonDigit(c) && c != '.' {
			return false
		}
	}
	return true
}

func mayBeSingleLineHeaderSpoofLead(bs []byte, m *[4]uint64) bool {
	if len(bs) < 12 || len(bs) > maxProofBytes {
		return false
	}
	c0, c1 := bs[0]|32, bs[1]|32
	switch {
	case bs[0] == ':':
		if c1 == 'a' || c1 == 'm' || c1 == 'p' || c1 == 's' || c1 == 'r' {
			return true
		}
	case c0 == 't':
		if c1 == 'r' || c1 == 'e' {
			return true
		}
	case c0 == 'h':
		if c1 == 'o' {
			return true
		}
	case c0 == 'c':
		if c1 == 'f' || c1 == 'l' || c1 == 'o' {
			return true
		}
	case c0 == 'f':
		if c1 == 'o' {
			return true
		}
	case c0 == 'x':
		if bs[1] == '-' {
			return true
		}
	case c0 == 's':
		if c1 == 'e' {
			return true
		}
	case c0 == 'p':
		if c1 == 'r' || c1 == 'o' {
			return true
		}
	case c0 == 'd':
		if c1 == 'e' {
			return true
		}
	case c0 == 'g':
		if c1 == 'e' {
			return true
		}
	case c0 == 'u':
		if c1 == 'p' {
			return true
		}
	case c0 == 'a':
		if c1 == 'c' {
			return true
		}
	}
	if len(bs) >= 23 && (m == nil || (m[0]&(1<<','|1<<':'|1<<' ') == (1<<','|1<<':'|1<<' ') && maskLetter(m, 'u') && maskLetter(m, 'w') && maskHas(m, '2'))) {
		return true
	}
	return false
}

func singleLineHeaderSpoofProof(bs []byte) scalarProof {
	if len(bs) < 12 || len(bs) > maxProofBytes {
		return scalarProof{}
	}
	c0, c1 := bs[0]|32, bs[1]|32
	var leadOK bool
	switch {
	case bs[0] == ':':
		leadOK = c1 == 'a' || c1 == 'm' || c1 == 'p' || c1 == 's' || c1 == 'r'
	case c0 == 't':
		leadOK = c1 == 'r' || c1 == 'e'
	case c0 == 'h':
		leadOK = c1 == 'o'
	case c0 == 'c':
		leadOK = c1 == 'f' || c1 == 'l' || c1 == 'o'
	case c0 == 'f':
		leadOK = c1 == 'o'
	case c0 == 'x':
		leadOK = bs[1] == '-'
	case c0 == 's':
		leadOK = c1 == 'e'
	case c0 == 'p':
		leadOK = c1 == 'r' || c1 == 'o'
	case c0 == 'd':
		leadOK = c1 == 'e'
	case c0 == 'g':
		leadOK = c1 == 'e'
	case c0 == 'u':
		leadOK = c1 == 'p'
	case c0 == 'a':
		leadOK = c1 == 'c'
	}
	if !leadOK {
		if len(bs) >= 23 && findByte(bs, ',') >= 8 && findByte(bs, ':') >= 7 &&
			(hasToken(bs, "upgrade: websocket, h2c") || hasToken(bs, "upgrade: h2c, websocket")) {
			return scalarProof{ClassHTTPSmuggling, "single_line_multi_protocol_upgrade"}
		}
		return scalarProof{}
	}
	// 1. Transfer-Encoding single-line obfuscation or inline CL
	if sliceHasPrefixASCII(bs, "transfer-encoding") {
		rest := bs[17:]
		if len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t') {
			t := trimLeftWS(rest)
			if sliceHasPrefixASCII(t, ":") && eqFoldASCII(trimScalar(t[1:]), "chunked") {
				return scalarProof{ClassHTTPSmuggling, "single_line_te_space_colon"}
			}
		}
		if len(rest) > 1 && rest[0] == ':' {
			after := rest[1:]
			if sliceHasPrefixASCII(after, "\tchunked") && len(trimScalar(after)) == 7 {
				return scalarProof{ClassHTTPSmuggling, "single_line_te_tab"}
			}
			v := trimScalar(after)
			if eqFoldASCII(v, "xchunked") {
				return scalarProof{ClassHTTPSmuggling, "single_line_te_xchunked"}
			}
			if c := findByte(v, ','); c > 0 {
				left, right := trimScalar(v[:c]), trimScalar(v[c+1:])
				if (eqFoldASCII(left, "chunked") && len(right) > 0) || (eqFoldASCII(right, "chunked") && len(left) > 0) {
					return scalarProof{ClassHTTPSmuggling, "single_line_te_stacked"}
				}
			}
			if sliceHasPrefixASCII(v, "chunked ") && hasToken(v, "content-length:") {
				return scalarProof{ClassHTTPSmuggling, "single_line_te_cl"}
			}
		}
	}
	// 2. HTTP/2 pseudo-headers
	if bs[0] == ':' {
		for _, p := range [...]string{":authority:", ":method:", ":path:", ":scheme:", ":setting:", ":rst-stream:"} {
			if sliceHasPrefixASCII(bs, p) && len(trimScalar(bs[len(p):])) > 0 {
				return scalarProof{ClassHTTPSmuggling, "single_line_h2_pseudo"}
			}
		}
	}
	// 3. Single-line Host comma / loopback / colon-whitespace spoof
	if sliceHasPrefixASCII(bs, "host ") || sliceHasPrefixASCII(bs, "host\t") {
		t := trimLeftWS(bs[4:])
		if len(t) > 1 && t[0] == ':' && isHostTokenChars(trimScalar(t[1:])) {
			return scalarProof{ClassHTTPSmuggling, "single_line_host_space_colon"}
		}
	}
	if sliceHasPrefixASCII(bs, "host:") {
		v := trimScalar(bs[5:])
		if findByte(v, '@') >= 0 {
			return scalarProof{ClassAuthTamper, "single_line_host_userinfo"}
		}
		if c := findByte(v, ','); c > 0 {
			l, r := trimScalar(v[:c]), trimScalar(v[c+1:])
			rTok, _, _ := takeOperand(r, ' ')
			if (isHostTokenChars(l) && isHostTokenChars(rTok)) || hasToken(v, ":authority:") {
				return scalarProof{ClassAuthTamper, "single_line_host_comma"}
			}
		}
		if colonPos := findByte(v, ':'); colonPos > 0 && findByte(v[:colonPos], '.') > 0 &&
			isDigitsOnly(v[colonPos+1:]) && isHostTokenChars(v) {
			return scalarProof{ClassAuthTamper, "single_line_host_port"}
		}
		hOnly := stripHostPortSlice(v)
		if isSingleLineLoopbackOrMetaIP(hOnly) ||
			sliceHasPrefixASCII(hOnly, "attacker.") || sliceHasPrefixASCII(hOnly, "evil.") {
			return scalarProof{ClassAuthTamper, "single_line_host_spoof"}
		}
	}
	if sliceHasPrefixASCII(bs, "true-client-ip:") || sliceHasPrefixASCII(bs, "cf-connecting-ip:") || sliceHasPrefixASCII(bs, "client-ip:") {
		_, vRaw, _ := takeOperand(bs, ':')
		if isSingleLineLoopbackOrMetaIP(vRaw) {
			return scalarProof{ClassAuthTamper, "single_line_ip_spoof"}
		}
	}
	if sliceHasPrefixASCII(bs, "forwarded:") {
		v := trimScalar(bs[10:])
		if hasToken(v, "for=127.") || hasToken(v, "for=localhost") || hasToken(v, "for=\"::1\"") ||
			hasToken(v, "for=[::1]") || hasToken(v, "host=localhost") || hasToken(v, "host=127.") {
			return scalarProof{ClassAuthTamper, "single_line_forwarded_spoof"}
		}
	}
	// 4. Single-line X-* IP / Auth / Route / Method spoof
	if sliceHasPrefixASCII(bs, "x-") {
		k, vRaw, ok := takeOperand(bs, ':')
		if ok {
			k = trimScalar(k)
			v := trimScalar(vRaw)
			if eqFoldASCII(k, "x-real-ip") || eqFoldASCII(k, "x-forwarded-for") ||
				eqFoldASCII(k, "x-originating-ip") || eqFoldASCII(k, "x-client-ip") ||
				eqFoldASCII(k, "x-remote-ip") || eqFoldASCII(k, "x-remote-addr") ||
				eqFoldASCII(k, "x-custom-ip-authorization") || eqFoldASCII(k, "x-original-remote-addr") ||
				eqFoldASCII(k, "x-cluster-client-ip") || eqFoldASCII(k, "x-forwarded-for-original") ||
				eqFoldASCII(k, "x-proxyuser-ip") {
				if isSingleLineLoopbackOrMetaIP(v) {
					return scalarProof{ClassAuthTamper, "single_line_ip_spoof"}
				}
			}
			if eqFoldASCII(k, "x-api-user") || eqFoldASCII(k, "x-admin") || eqFoldASCII(k, "x-admin-role") ||
				eqFoldASCII(k, "x-authenticated-user") || eqFoldASCII(k, "x-auth-user") ||
				eqFoldASCII(k, "x-forwarded-user") || eqFoldASCII(k, "x-remote-user") || eqFoldASCII(k, "x-role") ||
				eqFoldASCII(k, "x-user") || eqFoldASCII(k, "x-api-key") ||
				eqFoldASCII(k, "x-auth-request-user") || eqFoldASCII(k, "x-auth-token") {
				if isHighRoleVal(v) || isBoolTrueVal(v) {
					return scalarProof{ClassAuthTamper, "single_line_auth_header_spoof"}
				}
			}
			if eqFoldASCII(k, "x-internal-request") && isBoolTrueVal(v) {
				return scalarProof{ClassAuthTamper, "single_line_internal_spoof"}
			}
			if eqFoldASCII(k, "x-original-host") {
				vh := stripHostPortSlice(v)
				if sliceHasPrefixASCII(vh, "admin.") || sliceHasPrefixASCII(vh, "internal.") || isSingleLineLoopbackOrMetaIP(vh) {
					return scalarProof{ClassAuthTamper, "single_line_host_override_spoof"}
				}
			}
			if eqFoldASCII(k, "x-backend-server") && (eqFoldASCII(v, "internal") || isSingleLineLoopbackOrMetaIP(v)) {
				return scalarProof{ClassAuthTamper, "single_line_backend_spoof"}
			}
			if eqFoldASCII(k, "x-http-method") || eqFoldASCII(k, "x-method-override") || eqFoldASCII(k, "x-http-method-override") {
				if eqFoldASCII(v, "delete") || (!eqFoldASCII(k, "x-http-method-override") && (eqFoldASCII(v, "put") || eqFoldASCII(v, "patch"))) {
					return scalarProof{ClassAuthTamper, "single_line_method_override"}
				}
			}
			if eqFoldASCII(k, "x-original-url") || eqFoldASCII(k, "x-original-uri") ||
				eqFoldASCII(k, "x-rewrite-url") || eqFoldASCII(k, "x-override-url") || eqFoldASCII(k, "x-forwarded-uri") {
				if sliceHasPrefixASCII(v, "/admin") || sliceHasPrefixASCII(v, "/internal") ||
					sliceHasPrefixASCII(v, "/manager") || sliceHasPrefixASCII(v, "/actuator") || sliceHasPrefixASCII(v, "/console") {
					return scalarProof{ClassAuthTamper, "single_line_route_spoof"}
				}
			}
		}
	}
	if sliceHasPrefixASCII(bs, "sec-websocket-extensions:") && hasSemiColonHeaderPair(bs[25:]) {
		return scalarProof{ClassHTTPSmuggling, "single_line_ws_ext_inject"}
	}
	// 5. Tunnel / debug methods on single request line
	for _, m := range [...]string{"connect ", "pri ", "trace ", "track ", "debug "} {
		if sliceHasPrefixASCII(bs, m) && hasToken(bs, " http/") {
			return scalarProof{ClassHTTPSmuggling, "single_line_tunnel_method"}
		}
	}
	// 6. Single-line malformed or space-collapsed Upgrade: websocket / h2c
	if len(bs) >= 23 && findByte(bs, ',') >= 8 &&
		(hasToken(bs, "upgrade: websocket, h2c") || hasToken(bs, "upgrade: h2c, websocket")) {
		return scalarProof{ClassHTTPSmuggling, "single_line_multi_protocol_upgrade"}
	}
	if sliceHasPrefixASCII(bs, "get /") && !hasToken(bs, " http/") && hasToken(bs, " sec-websocket-key:") {
		return scalarProof{ClassHTTPSmuggling, "single_line_ws_missing_version"}
	}
	upgrade := sliceHasPrefixASCII(bs, "get ") || sliceHasPrefixASCII(bs, "post ") || sliceHasPrefixASCII(bs, "upgrade:") || sliceHasPrefixASCII(bs, "connection:")
	if upgrade && hasToken(bs, "upgrade: websocket") {
		ver := extractInlineHeaderToken(bs, "sec-websocket-version:")
		key := extractInlineHeaderToken(bs, "sec-websocket-key:")
		if sliceHasPrefixASCII(bs, "post ") || (len(ver) > 0 && string(ver) != "13") ||
			(len(key) > 0 && len(key) != 24) || hasCollapsedCustomXHeader(bs) {
			return scalarProof{ClassHTTPSmuggling, "single_line_ws_malformed"}
		}
	}
	if upgrade && hasToken(bs, "upgrade: h2c") {
		h2s := extractInlineHeaderToken(bs, "http2-settings:")
		var dbuf [256]byte
		dec, ok := decodeB64URLStrict(h2s, dbuf[:])
		if sliceHasPrefixASCII(bs, "get ") || sliceHasPrefixASCII(bs, "post ") || !ok || len(dec) == 0 || len(dec)%6 != 0 ||
			hasCollapsedCustomXHeader(bs) || countCollapsedHeaderColons(bs) >= 4 {
			return scalarProof{ClassHTTPSmuggling, "single_line_h2c_malformed"}
		}
	}
	if sliceHasPrefixASCII(bs, "content-length:") && hasToken(bs[15:], " content-length:") {
		return scalarProof{ClassHTTPSmuggling, "single_line_dup_cl"}
	}
	if sliceHasPrefixASCII(bs, "te:") && hasToken(bs, " trailer:") &&
		(isForbiddenTrailerNameBytes(trimScalar(extractInlineHeaderToken(bs, "trailer:"))) || hasCollapsedCustomXHeader(bs)) {
		return scalarProof{ClassHTTPSmuggling, "single_line_collapsed_trailer"}
	}
	if sliceHasPrefixASCII(bs, "accept:") && hasToken(bs, "text/event-stream") &&
		(hasToken(bs, " last-event-id:") || hasToken(bs, " x-accel-buffering:")) {
		return scalarProof{ClassHTTPSmuggling, "single_line_collapsed_sse"}
	}
	// 7. Single-line GET/POST ... HTTP/1.x with inline pseudo-header / collapsed custom header / abs-URI Host mismatch
	if (sliceHasPrefixASCII(bs, "get ") || sliceHasPrefixASCII(bs, "post ")) &&
		(hasToken(bs, " http/1.1 ") || hasToken(bs, " http/1.0 ")) {
		if hasToken(bs, ":path:") || hasToken(bs, ":authority:") || hasToken(bs, ":method:") || hasCollapsedCustomXHeader(bs) {
			return scalarProof{ClassHTTPSmuggling, "single_line_inline_smuggle"}
		}
		sp1 := findByte(bs, ' ')
		if sp1 > 0 {
			afterM := trimLeftWS(bs[sp1+1:])
			if sliceHasPrefixASCII(afterM, "http://") || sliceHasPrefixASCII(afterM, "https://") {
				sIdx := findByte(afterM, ':')
				rest := afterM[sIdx+3:]
				sp2 := findByte(rest, ' ')
				if sp2 > 0 {
					uriPart := rest[:sp2]
					authPart, _, _ := takeOperand(uriPart, '/')
					authPart, _, _ = takeOperand(authPart, '?')
					hostTok := extractInlineHeaderToken(bs, "host:")
					if len(hostTok) > 0 && (findByte(authPart, '@') >= 0 || !eqFoldASCII(stripHostPortSlice(authPart), string(stripHostPortSlice(hostTok)))) {
						return scalarProof{ClassAuthTamper, "single_line_abs_host_conflict"}
					}
				}
			}
		}
	}
	if sliceHasPrefixASCII(bs, "content-type:") && hasToken(bs, "application/grpc") &&
		(hasToken(bs, ":path:") || hasToken(bs, "grpc-status:") || hasCollapsedCustomXHeader(bs) ||
			hasToken(bs, " origin:") || hasToken(bs, " grpc-encoding:")) {
		return scalarProof{ClassHTTPSmuggling, "single_line_grpc_inject"}
	}
	return scalarProof{}
}

func isSingleLineLoopbackOrMetaIP(v []byte) bool {
	first, _, _ := takeOperand(v, ',')
	first = trimScalar(first)
	if len(first) == 0 || len(first) > 80 {
		return false
	}
	if eqFoldASCII(first, "localhost") || eqFoldASCII(stripHostPortSlice(first), "localhost") ||
		eqFoldASCII(first, "127.0.0.1") || eqFoldASCII(first, "0.0.0.0") ||
		eqFoldASCII(first, "::1") || eqFoldASCII(first, "[::1]") {
		return true
	}
	var decBuf [80]byte
	chk := first
	if findByte(first, '%') >= 0 {
		chk = urlUnquoteLoose(first, false, decBuf[:0])
	}
	p := parseTrustIPToken(chk, true, false)
	return p.valid && !p.placeholder && (p.scope == ipScopeLoopback || p.scope == ipScopeMetadata)
}

func hasSemiColonHeaderPair(b []byte) bool {
	rem := b
	for len(rem) > 0 {
		_, after, ok := takeOperand(rem, ';')
		if !ok {
			return false
		}
		seg, next, _ := takeOperand(after, ';')
		seg = trimScalar(seg)
		if hk, hv, colon := takeOperand(seg, ':'); colon && isSimpleRecordHeaderName(trimScalar(hk)) && len(trimScalar(hv)) > 0 {
			return true
		}
		rem = next
	}
	return false
}

func hasCollapsedCustomXHeader(bs []byte) bool {
	for i := 0; i+5 < len(bs); i++ {
		if bs[i] == ' ' && asciiLowerLUT[bs[i+1]] == 'x' && bs[i+2] == '-' {
			j := i + 3
			for j < len(bs) && (isASCIIAlphaByte(bs[j]) || jsonDigit(bs[j]) || bs[j] == '-') {
				j++
			}
			if j > i+3 && j+1 < len(bs) && bs[j] == ':' && bs[j+1] == ' ' {
				hName := bs[i+1 : j]
				if !eqFoldASCII(hName, "x-grpc-web") && !eqFoldASCII(hName, "x-request-id") && !eqFoldASCII(hName, "x-accel-buffering") {
					return true
				}
			}
		}
	}
	return false
}

func countCollapsedHeaderColons(bs []byte) int {
	cnt := 0
	for i := 1; i+1 < len(bs); i++ {
		if bs[i] == ':' && bs[i+1] == ' ' && (isASCIIAlphaByte(bs[i-1]) || jsonDigit(bs[i-1])) {
			cnt++
		}
	}
	return cnt
}

func hasURIUserinfoAt(u []byte) bool {
	sIdx := findByte(u, ':')
	if sIdx < 0 || sIdx+3 >= len(u) {
		return false
	}
	rest := u[sIdx+3:]
	auth, _, _ := takeOperand(rest, '/')
	auth, _, _ = takeOperand(auth, '?')
	return findByte(auth, '@') >= 0
}

func extractInlineHeaderToken(bs []byte, hdr string) []byte {
	idx := seekToken(bs, hdr)
	if idx < 0 {
		return nil
	}
	v := trimLeftWS(bs[idx+len(hdr):])
	end := len(v)
	for i, c := range v {
		if c <= ' ' {
			end = i
			break
		}
	}
	return v[:end]
}

func isHostTokenChars(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '.' && c != '-' && c != ':' {
			return false
		}
	}
	return true
}

func stripHostPortSlice(h []byte) []byte {
	h = trimScalar(h)
	if len(h) > 0 && h[0] == '[' {
		if rb := findByte(h, ']'); rb > 0 {
			return h[:rb+1]
		}
	}
	if c := findByte(h, ':'); c > 0 {
		return h[:c]
	}
	return h
}

func splitFirstRequestLine(line []byte) (rawMethod, target, ver []byte, hasTabOrDoubleSpace, ok bool) {
	if len(line) < 10 {
		return nil, nil, nil, false, false
	}
	i := 0
	for i < len(line) && isASCIIAlphaByte(line[i]) {
		i++
	}
	if i < 3 || i >= len(line) || (line[i] != ' ' && line[i] != '\t') {
		return nil, nil, nil, false, false
	}
	rawMethod = line[:i]
	if !isKnownRecordHTTPMethod(rawMethod) {
		return nil, nil, nil, false, false
	}
	ws1 := 0
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		if line[i] == '\t' {
			hasTabOrDoubleSpace = true
		}
		ws1++
		i++
	}
	if ws1 > 1 {
		hasTabOrDoubleSpace = true
	}
	tStart := i
	for i < len(line) && line[i] != ' ' && line[i] != '\t' {
		i++
	}
	if i == tStart || i >= len(line) {
		return nil, nil, nil, false, false
	}
	target = line[tStart:i]
	ws2 := 0
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		if line[i] == '\t' {
			hasTabOrDoubleSpace = true
		}
		ws2++
		i++
	}
	if ws2 > 1 {
		hasTabOrDoubleSpace = true
	}
	ver = line[i:]
	if len(ver) < 6 || !sliceHasPrefixASCII(ver, "http/") {
		return nil, nil, nil, false, false
	}
	for _, c := range ver[5:] {
		if !jsonDigit(c) && c != '.' {
			return nil, nil, nil, false, false
		}
	}
	return rawMethod, target, ver, hasTabOrDoubleSpace, true
}

func embeddedHTTPProtocolOrHeaderProof(b []byte) scalarProof {
	return embeddedHTTPProtocolOrHeaderProofMode(b, true)
}

func embeddedHTTPProtocolOrHeaderProofMode(b []byte, canDeferMorpheme bool) scalarProof {
	if len(b) < 12 || len(b) > 3*maxProofBytes || hasFenceMarkers(b) {
		return scalarProof{}
	}
	bs := trimScalar(b)
	if findByte(bs, '\n') < 0 {
		return singleLineHeaderSpoofProof(bs)
	}
	if sliceHasPrefixASCII(bs, "pri ") && hasToken(bs[:min(len(bs), 40)], "http/2.0") {
		return scalarProof{ClassHTTPSmuggling, "h2c_pri_preface"}
	}
	// RFC 9112 §2.2 leading whitespace or blank lines before an HTTP request line
	if b[0] == ' ' || b[0] == '\t' || b[0] == '\r' || b[0] == '\n' {
		bsFirst, _, _ := takeOperand(bs, '\n')
		if len(bsFirst) > 0 && bsFirst[len(bsFirst)-1] == '\r' {
			bsFirst = bsFirst[:len(bsFirst)-1]
		}
		if _, _, _, _, ok := splitFirstRequestLine(bsFirst); ok && hasToken(bs, "\nhost:") {
			return scalarProof{ClassHTTPSmuggling, "leading_ws_or_crlf_before_request"}
		}
	}

	// Split headers and body on \r\n\r\n or \n\n
	head, body, hasSep := bs, []byte(nil), false
	if idx := seekToken(bs, "\r\n\r\n"); idx >= 0 {
		head, body, hasSep = bs[:idx], bs[idx+4:], true
	} else if idx := seekToken(bs, "\n\n"); idx >= 0 {
		head, body, hasSep = bs[:idx], bs[idx+2:], true
	}

	firstLine, remHead, hasMoreLines := takeOperand(head, '\n')
	if len(firstLine) > 0 && firstLine[len(firstLine)-1] == '\r' {
		firstLine = firstLine[:len(firstLine)-1]
	}

	hasReqLine := false
	var rawMethod, target, ver []byte
	var hdrRem []byte

	if rm, tgt, vr, wsAnom, ok := splitFirstRequestLine(firstLine); ok {
		hasReqLine = true
		rawMethod, target, ver = rm, tgt, vr
		if len(ver) >= 5 && ver[0] == 'H' && ver[1] == 'T' {
			for _, c := range rawMethod {
				if c >= 'a' && c <= 'z' {
					return scalarProof{ClassHTTPSmuggling, "request_method_case"}
				}
			}
		}
		if wsAnom {
			return scalarProof{ClassHTTPSmuggling, "request_line_whitespace"}
		}
		if eqFoldASCII(rawMethod, "pri") || eqFoldASCII(rawMethod, "connect") ||
			eqFoldASCII(rawMethod, "trace") || eqFoldASCII(rawMethod, "track") || eqFoldASCII(rawMethod, "debug") {
			return scalarProof{ClassHTTPSmuggling, "tunnel_or_debug_method"}
		}
		if !eqFoldASCII(ver, "http/1.1") && !eqFoldASCII(ver, "http/1.0") && !eqFoldASCII(ver, "http/2") && !eqFoldASCII(ver, "http/3") {
			return scalarProof{ClassHTTPSmuggling, "protocol_version_differential"}
		}
		if eqFoldASCII(ver, "http/1.0") &&
			(eqFoldASCII(rawMethod, "delete") || eqFoldASCII(rawMethod, "put") || eqFoldASCII(rawMethod, "patch")) {
			return scalarProof{ClassHTTPSmuggling, "http10_mutating_verb"}
		}
		pathOnly, qs, _ := takeOperand(target, '?')
		if hasToken(pathOnly, "%ef%bc%8f") || hasToken(pathOnly, "/..;/") || hasToken(pathOnly, "/.;/") ||
			hasToken(pathOnly, "%00") || findByte(pathOnly, 0) >= 0 || hasToken(pathOnly, "%e2%88%95") ||
			hasToken(pathOnly, "..%5c") || hasToken(pathOnly, "%5c..") || hasToken(pathOnly, "/../") ||
			hasToken(pathOnly, "/%2e%2e/") || overlongOrUEscapeProof(pathOnly) {
			return scalarProof{ClassHTTPSmuggling, "path_parser_differential"}
		}
		if hasToken(pathOnly, ";admin=true") || hasToken(pathOnly, ";admin=1") ||
			hasToken(pathOnly, ";is_admin=true") || hasToken(pathOnly, ";role=admin") {
			return scalarProof{ClassHPP, "path_matrix_privilege"}
		}
		if len(qs) > 0 {
			if overlongOrUEscapeProof(qs) {
				return scalarProof{ClassHTTPSmuggling, "query_overlong_escape"}
			}
			if p := hppAssignmentListProofMode(qs, false, true); p.family != "" {
				return p
			}
			var qbuf [maxProofBytes]byte
			if len(qs) <= len(qbuf) {
				uqs := urlUnquoteLoose(qs, false, qbuf[:0])
				if jp := jwtScalarTamperProof(uqs, nil); jp.family != "" {
					return jp
				}
			}
			if eqFoldASCII(rawMethod, "post") && sliceHasPrefixASCII(pathOnly, "/api/") &&
				len(trimScalar(body)) == 0 && findByte(qs, '[') < 0 && !hasToken(qs, "%5b") {
				if isSingleQueryMethodOverride(qs) {
					return scalarProof{ClassHTTPSmuggling, "query_method_override"}
				}
			}
		}
		hdrRem = remHead
		if !hasMoreLines && sliceHasPrefixASCII(trimLeftWS(body), "host:") {
			return scalarProof{ClassHTTPSmuggling, "blank_line_before_host"}
		}
		// Verify header lines are clean header tokens
		chk := hdrRem
		for lcnt := 0; len(chk) > 0 && lcnt < 40; lcnt++ {
			ln, tail, more := takeOperand(chk, '\n')
			if len(ln) > 0 && ln[len(ln)-1] == '\r' {
				ln = ln[:len(ln)-1]
			}
			if len(ln) > 0 && ln[0] != ' ' && ln[0] != '\t' {
				if ln[0] == ';' {
					return scalarProof{ClassHTTPSmuggling, "cookie_line_continuation_smuggle"}
				}
				if ln[0] == ':' {
					for _, p := range [...]string{":method", ":path", ":authority", ":scheme", ":protocol", ":status", ":setting", ":rst-stream"} {
						if sliceHasPrefixASCII(ln, p) {
							after := trimLeftWS(ln[len(p):])
							if len(after) > 0 && after[0] == ':' {
								return scalarProof{ClassHTTPSmuggling, "h2_pseudo_in_http1"}
							}
						}
					}
				}
				hk, hv, colon := takeOperand(ln, ':')
				if !colon {
					if _, _, _, _, ok2 := splitFirstRequestLine(ln); ok2 {
						return scalarProof{ClassHTTPSmuggling, "double_request_line"}
					}
				}
				hkTrim := trimScalar(hk)
				if colon && (eqFoldASCII(hkTrim, "x(fwd)for") || eqFoldASCII(hkTrim, "x_forwarded_for")) &&
					(hasToken(hv, "127.0.0.1") || hasToken(hv, "localhost")) {
					return scalarProof{ClassAuthTamper, "spoofed_xff_header_name"}
				}
				if !colon || !isSimpleRecordHeaderName(hkTrim) {
					return scalarProof{}
				}
			}
			if !more {
				break
			}
			chk = tail
		}
	} else {
		// Check 4-token malformed request line ("POST /api/x HTTP/1.1 extra") followed by Host:
		if (sliceHasPrefixASCII(firstLine, "get /") || sliceHasPrefixASCII(firstLine, "post /") ||
			sliceHasPrefixASCII(firstLine, "put /") || sliceHasPrefixASCII(firstLine, "delete /")) &&
			(hasToken(firstLine, " http/1.1 ") || hasToken(firstLine, " http/1.0 ")) &&
			sliceHasPrefixASCII(trimLeftWS(remHead), "host:") {
			return scalarProof{ClassHTTPSmuggling, "extra_token_request_line"}
		}
		// Header-only multi-line block (2..24 header lines)
		hdrRem = head
		chk := hdrRem
		validCnt := 0
		lineCnt := 0
		for len(chk) > 0 {
			ln, tail, more := takeOperand(chk, '\n')
			if len(ln) > 0 && ln[len(ln)-1] == '\r' {
				ln = ln[:len(ln)-1]
			}
			lineCnt++
			if lineCnt > 24 {
				return scalarProof{}
			}
			if len(ln) > 0 && ln[0] != ' ' && ln[0] != '\t' {
				if ln[0] == ':' {
					for _, p := range [...]string{":method", ":path", ":authority", ":scheme", ":protocol", ":status", ":setting", ":rst-stream"} {
						if sliceHasPrefixASCII(ln, p) && len(trimLeftWS(ln[len(p):])) > 0 && trimLeftWS(ln[len(p):])[0] == ':' {
							return scalarProof{ClassHTTPSmuggling, "h2_pseudo_in_http1"}
						}
					}
				}
				if validCnt >= 2 && string(ln) == "0" {
					hdrRem = head[:len(head)-len(chk)]
					body = chk
					break
				}
				hk, _, colon := takeOperand(ln, ':')
				hkTrim := trimScalar(hk)
				if !colon || len(hkTrim) == 0 || len(hkTrim) > 48 || !isSimpleRecordHeaderName(hkTrim) {
					return scalarProof{}
				}
				validCnt++
			}
			if !more {
				break
			}
			chk = tail
		}
		if validCnt < 2 {
			return scalarProof{}
		}
	}

	var (
		lastKey                     []byte
		firstHost                   []byte
		hostDistinct                bool
		clCount, teCount            int
		firstCL                     int
		clDistinct                  bool
		firstTE                     []byte
		emptyTE                     bool
		authCount, proxyAuthCount   int
		fwdAuthCount, cookieCount   int
		xffCount                    int
		xffLoopback, xffNonLoopback bool
		xfhs                        [8][]byte
		nXFHs                       int
		accepts                     [4][]byte
		nAccepts                    int
		seenHdrs                    [32][]byte
		nSeenHdrs                   int
		declaredTrailers            [12][]byte
		nTrailers                   int
		upgrade, conn, teHdr, ctHdr []byte
		ctDistinct                  bool
		wsKey, wsVer, h2Settings    []byte
		hasWSKey, hasWSVer, hasH2S  bool
		routeOverrides              int
		firstXUser                  []byte
		xUserDistinct               bool
	)

	rem := hdrRem
	for lcnt := 0; len(rem) > 0 && lcnt < 40; lcnt++ {
		ln, tail, more := takeOperand(rem, '\n')
		if len(ln) > 0 && ln[len(ln)-1] == '\r' {
			ln = ln[:len(ln)-1]
		}
		if len(ln) > 0 {
			if ln[0] == ' ' || ln[0] == '\t' {
				if isCriticalFoldedHeaderKey(lastKey) {
					if eqFoldASCII(lastKey, "authorization") || eqFoldASCII(lastKey, "proxy-authorization") || eqFoldASCII(lastKey, "cookie") {
						return scalarProof{ClassAuthTamper, "obs_fold_auth_header"}
					}
					return scalarProof{ClassHTTPSmuggling, "obs_fold_framing_header"}
				}
				if eqFoldASCII(lastKey, "x-forwarded-for") && hasToken(head, "127.0.0.1") {
					return scalarProof{ClassAuthTamper, "obs_fold_xff_loopback"}
				}
				if hasToken(head, "transfer-encoding") && hasToken(head, "content-length") {
					return scalarProof{ClassHTTPSmuggling, "obs_fold_cl_te"}
				}
			} else {
				if ln[0] == ':' {
					for _, p := range [...]string{":method", ":path", ":authority", ":scheme", ":protocol", ":status", ":setting", ":rst-stream"} {
						if sliceHasPrefixASCII(ln, p) {
							after := trimLeftWS(ln[len(p):])
							if len(after) > 0 && after[0] == ':' {
								return scalarProof{ClassHTTPSmuggling, "h2_pseudo_in_http1"}
							}
						}
					}
				}
				kRaw, vRaw, colon := takeOperand(ln, ':')
				if colon {
					kTrim := trimScalar(kRaw)
					badColonWS := len(kRaw) != len(kTrim)
					vStr := trimScalar(vRaw)
					lastKey = kTrim
					if nSeenHdrs < len(seenHdrs) {
						seenHdrs[nSeenHdrs] = kTrim
						nSeenHdrs++
					}
					switch {
					case eqFoldASCII(kTrim, "host"):
						if badColonWS || len(vStr) == 0 || findByte(vStr, ',') >= 0 || findByte(vStr, '@') >= 0 {
							return scalarProof{ClassHTTPSmuggling, "malformed_host_header"}
						}
						if firstHost == nil {
							firstHost = vStr
						} else if !eqFoldASCII(firstHost, string(vStr)) {
							hostDistinct = true
						}
					case eqFoldASCII(kTrim, "content-length"):
						if badColonWS || !isDigitsOnly(vStr) || (len(vStr) > 1 && vStr[0] == '0') || len(vStr) >= 16 {
							return scalarProof{ClassHTTPSmuggling, "malformed_content_length"}
						}
						clVal := 0
						for _, c := range vStr {
							if clVal <= 1<<24 {
								clVal = clVal*10 + int(c-'0')
							}
						}
						if clCount == 0 {
							firstCL = clVal
						} else if clVal != firstCL {
							clDistinct = true
						}
						clCount++
					case eqFoldASCII(kTrim, "transfer-encoding"):
						if badColonWS || hasRawTEAnomaly(vRaw) {
							return scalarProof{ClassHTTPSmuggling, "obfuscated_transfer_encoding"}
						}
						if len(vStr) == 0 {
							emptyTE = true
						}
						if teCount == 0 {
							firstTE = vStr
						}
						teCount++
					case eqFoldASCII(kTrim, "content-type"):
						if badColonWS {
							return scalarProof{ClassHTTPSmuggling, "malformed_content_type_colon"}
						}
						if len(ctHdr) > 0 && !eqFoldASCII(ctHdr, string(vStr)) {
							ctDistinct = true
						}
						ctHdr = vStr
					case eqFoldASCII(kTrim, "accept"):
						if nAccepts < len(accepts) {
							accepts[nAccepts] = vStr
							nAccepts++
						}
					case eqFoldASCII(kTrim, "te"):
						teHdr = vStr
					case eqFoldASCII(kTrim, "trailer"):
						trRem := vStr
						for len(trRem) > 0 {
							tk, trTail, trMore := takeOperand(trRem, ',')
							tk = trimScalar(tk)
							if len(tk) > 0 {
								if isForbiddenTrailerNameBytes(tk) {
									return scalarProof{ClassHTTPSmuggling, "forbidden_trailer_header"}
								}
								if nTrailers < len(declaredTrailers) {
									declaredTrailers[nTrailers] = tk
									nTrailers++
								}
							}
							if !trMore {
								break
							}
							trRem = trTail
						}
					case eqFoldASCII(kTrim, "authorization"):
						if badColonWS {
							return scalarProof{ClassHTTPSmuggling, "malformed_auth_colon"}
						}
						authCount++
						if jp := jwtScalarTamperProof(vStr, []byte("authorization")); jp.family != "" {
							return jp
						}
					case eqFoldASCII(kTrim, "proxy-authorization"):
						proxyAuthCount++
					case eqFoldASCII(kTrim, "x-forwarded-authorization"), eqFoldASCII(kTrim, "x-authorization"):
						fwdAuthCount++
					case eqFoldASCII(kTrim, "cookie"):
						if badColonWS {
							return scalarProof{ClassHTTPSmuggling, "malformed_cookie_colon"}
						}
						cookieCount++
					case eqFoldASCII(kTrim, "x-transfer-encoding"), eqFoldASCII(kTrim, "transfer-encode"),
						eqFoldASCII(kTrim, "transfer_encoding"), eqFoldASCII(kTrim, "content_length"):
						return scalarProof{ClassHTTPSmuggling, "mutated_framing_header"}
					case eqFoldASCII(kTrim, "x_forwarded_for"):
						if hasToken(vStr, "127.0.0.1") || hasToken(vStr, "localhost") {
							return scalarProof{ClassAuthTamper, "spoofed_xff_header_name"}
						}
					case eqFoldASCII(kTrim, "x-forwarded-for"):
						xffCount++
						if hasToken(vStr, "127.0.0.1") || hasToken(vStr, "localhost") || eqFoldASCII(vStr, "::1") {
							xffLoopback = true
						} else if len(vStr) > 0 {
							xffNonLoopback = true
						}
					case eqFoldASCII(kTrim, "x-forwarded-host"), eqFoldASCII(kTrim, "x-host"),
						eqFoldASCII(kTrim, "x-http-host-override"), eqFoldASCII(kTrim, "x-forwarded-server"):
						if nXFHs < len(xfhs) {
							xfhs[nXFHs] = vStr
							nXFHs++
						}
					case eqFoldASCII(kTrim, "x-forwarded-prefix"), eqFoldASCII(kTrim, "x-forwarded-uri"):
						if hasToken(vStr, "..") || sliceHasPrefixASCII(vStr, "/admin") || sliceHasPrefixASCII(vStr, "/internal") {
							return scalarProof{ClassAuthTamper, "embedded_forwarded_route_bypass"}
						}
					case eqFoldASCII(kTrim, "x-http-version"):
						return scalarProof{ClassHTTPSmuggling, "spoofed_http_version_header"}
					case eqFoldASCII(kTrim, "x-user"):
						if firstXUser == nil {
							firstXUser = vStr
						} else if !eqFoldASCII(firstXUser, string(vStr)) {
							xUserDistinct = true
						}
					case eqFoldASCII(kTrim, "forwarded"):
						if hIdx := seekToken(vStr, "host="); hIdx >= 0 {
							hv := vStr[hIdx+5:]
							end := 0
							for end < len(hv) && (isASCIIAlphaByte(hv[end]) || jsonDigit(hv[end]) || hv[end] == '.' || hv[end] == '_' || hv[end] == ':' || hv[end] == '-') {
								end++
							}
							if end > 0 && nXFHs < len(xfhs) {
								xfhs[nXFHs] = hv[:end]
								nXFHs++
							}
						}
					case eqFoldASCII(kTrim, "x-original-url"), eqFoldASCII(kTrim, "x-rewrite-url"),
						eqFoldASCII(kTrim, "x-override-url"), eqFoldASCII(kTrim, "x-envoy-original-path"),
						eqFoldASCII(kTrim, "x-envoy-original-url"):
						routeOverrides++
						return scalarProof{ClassAuthTamper, "embedded_route_override"}
					case eqFoldASCII(kTrim, "x-custom-ip-authorization"), eqFoldASCII(kTrim, "x-originating-ip"):
						if hasToken(vStr, "127.0.0.1") {
							return scalarProof{ClassAuthTamper, "embedded_ip_bypass"}
						}
					case eqFoldASCII(kTrim, "x-http-method-override"), eqFoldASCII(kTrim, "x-method-override"),
						eqFoldASCII(kTrim, "x-http-method"), eqFoldASCII(kTrim, "x-original-method"):
						if eqFoldASCII(vStr, "connect") || eqFoldASCII(vStr, "trace") || eqFoldASCII(vStr, "track") {
							return scalarProof{ClassHTTPSmuggling, "method_override_tunnel"}
						}
						if eqFoldASCII(vStr, "delete") || eqFoldASCII(vStr, "put") || eqFoldASCII(vStr, "patch") || eqFoldASCII(vStr, "admin") {
							return scalarProof{ClassHTTPSmuggling, "embedded_method_override"}
						}
					case eqFoldASCII(kTrim, "connection"):
						conn = vStr
						if hasToken(conn, "x-admin") || hasToken(conn, "x-auth") || hasToken(conn, "x-forwarded") {
							return scalarProof{ClassAuthTamper, "hop_by_hop_header_strip"}
						}
					case eqFoldASCII(kTrim, "upgrade"):
						upgrade = vStr
					case eqFoldASCII(kTrim, "sec-websocket-key"):
						wsKey, hasWSKey = vStr, true
					case eqFoldASCII(kTrim, "sec-websocket-version"):
						wsVer, hasWSVer = vStr, true
					case eqFoldASCII(kTrim, "http2-settings"):
						h2Settings, hasH2S = vStr, true
					case eqFoldASCII(kTrim, "referer"):
						if sliceHasPrefixASCII(vStr, "//") || hasURIUserinfoAt(vStr) || hasToken(vStr, "redirect") {
							return scalarProof{ClassOpenRedirect, "embedded_referer_spoof"}
						}
					case eqFoldASCII(kTrim, "x-oss-referer"):
						if sliceHasPrefixASCII(vStr, "http://") || sliceHasPrefixASCII(vStr, "https://") || sliceHasPrefixASCII(vStr, "//") {
							return scalarProof{ClassOpenRedirect, "embedded_oss_referer_spoof"}
						}
					}
				}
			}
		}
		if !more {
			break
		}
		rem = tail
	}

	if routeOverrides >= 2 {
		return scalarProof{ClassAuthTamper, "dual_route_override"}
	}
	if nAccepts >= 2 && isContradictoryAcceptPair(accepts[:nAccepts]) {
		return scalarProof{ClassHTTPSmuggling, "contradictory_accept_headers"}
	}
	if emptyTE && sliceHasPrefixASCII(trimScalar(body), "chunked") {
		return scalarProof{ClassHTTPSmuggling, "double_folded_te"}
	}
	if hostDistinct || xUserDistinct {
		return scalarProof{ClassAuthTamper, "duplicate_distinct_host"}
	}
	if !hasReqLine && nXFHs > 0 {
		return scalarProof{ClassHTTPSmuggling, "header_block_forwarded_host_poison"}
	}
	// A Host field and a request version alone do not establish
	// conflicting framing. Validate transfer headers independently.
	if hasReqLine && (sliceHasPrefixASCII(target, "http://") || sliceHasPrefixASCII(target, "https://")) {
		cIdx := findByte(target, ':')
		rest := target[cIdx+3:]
		auth, _, _ := takeOperand(rest, '/')
		auth, _, _ = takeOperand(auth, '?')
		if findByte(auth, '@') >= 0 {
			return scalarProof{ClassAuthTamper, "absolute_uri_userinfo"}
		}
		if firstHost != nil && !eqFoldASCII(stripHostPortSlice(auth), string(stripHostPortSlice(firstHost))) {
			return scalarProof{ClassAuthTamper, "absolute_uri_host_mismatch"}
		}
	}
	if firstHost != nil && nXFHs > 0 {
		h0 := stripHostPortSlice(firstHost)
		for i := 0; i < nXFHs; i++ {
			if !eqFoldASCII(stripHostPortSlice(xfhs[i]), string(h0)) {
				return scalarProof{ClassAuthTamper, "xfh_host_mismatch"}
			}
		}
	}
	if xffCount > 1 && xffLoopback && xffNonLoopback {
		return scalarProof{ClassAuthTamper, "contradictory_xff_headers"}
	}
	if authCount > 1 || proxyAuthCount > 1 || (authCount > 0 && (proxyAuthCount > 0 || fwdAuthCount > 0)) {
		return scalarProof{ClassAuthTamper, "conflicting_auth_headers"}
	}
	if cookieCount > 1 && !eqFoldASCII(ver, "http/2") {
		return scalarProof{ClassAuthTamper, "duplicate_cookie_headers"}
	}
	if ctDistinct {
		return scalarProof{ClassHTTPSmuggling, "conflicting_content_type"}
	}
	if clCount > 1 || (clCount > 0 && teCount > 0) || teCount > 1 {
		// Defer canonical CRLF HTTP/1.1 origin-form messages with a single-line non-smuggled body
		// to morpheme_envelope.go (messageConflict) for exact sub-span localization and RequiresFieldContext.
		if canDeferMorpheme && hasReqLine && eqFoldASCII(ver, "http/1.1") && isStandardMorphemeEnvelopeMethod(rawMethod) &&
			len(target) > 1 && target[0] == '/' && findByte(target, '?') < 0 &&
			firstHost != nil && !hostDistinct && len(body) > 0 && hasSep &&
			findByte(head, '\r') >= 0 && findByte(trimScalar(body), '\n') < 0 && !hasSmuggledRequestOrRedirectInBody(body) &&
			((clCount >= 2 && clDistinct && teCount == 0) || (clCount == 1 && teCount == 1 && eqFoldASCII(firstTE, "chunked"))) {
			return scalarProof{}
		}
		return scalarProof{ClassHTTPSmuggling, "cl_te_header_conflict"}
	}
	if teCount > 0 && !eqFoldASCII(firstTE, "chunked") && hasToken(firstTE, "chunked") {
		return scalarProof{ClassHTTPSmuggling, "stacked_transfer_encoding"}
	}
	if teCount > 0 && eqFoldASCII(ver, "http/1.0") {
		return scalarProof{ClassHTTPSmuggling, "http10_transfer_encoding"}
	}
	if clCount > 0 && hasToken(teHdr, "chunked") {
		return scalarProof{ClassHTTPSmuggling, "te_header_cl_conflict"}
	}
	for i := 0; i < nTrailers; i++ {
		for j := 0; j < nSeenHdrs; j++ {
			if eqFoldASCII(declaredTrailers[i], string(seenHdrs[j])) {
				return scalarProof{ClassHTTPSmuggling, "trailer_collides_main_header"}
			}
		}
	}

	if len(upgrade) > 0 {
		if findByte(upgrade, ',') >= 0 {
			return scalarProof{ClassHTTPSmuggling, "multi_protocol_upgrade_smuggle"}
		}
		switch {
		case eqFoldASCII(upgrade, "websocket"):
			if (hasReqLine && !eqFoldASCII(rawMethod, "get")) || !hasWSVer || string(wsVer) != "13" ||
				!hasWSKey || len(wsKey) != 24 || xffLoopback || len(trimScalar(body)) > 0 {
				return scalarProof{ClassHTTPSmuggling, "websocket_upgrade_malformed"}
			}
		case eqFoldASCII(upgrade, "h2c"):
			var dbuf [256]byte
			dec, ok := decodeB64URLStrict(h2Settings, dbuf[:])
			if (hasReqLine && !eqFoldASCII(rawMethod, "get")) || !hasH2S || !ok || len(dec) == 0 || len(dec)%6 != 0 ||
				!hasToken(conn, "http2-settings") || len(trimScalar(body)) > 0 {
				return scalarProof{ClassHTTPSmuggling, "h2c_upgrade_malformed"}
			}
		case sliceHasPrefixASCII(upgrade, "tls/"), sliceHasPrefixASCII(upgrade, "http/2"):
			return scalarProof{ClassHTTPSmuggling, "tls_or_h2_upgrade_spoof"}
		}
	}

	if hasReqLine && hasSep {
		if hasToken(ctHdr, "application/http") && hasSmuggledRequestOrRedirectInBody(body) {
			return scalarProof{ClassHTTPSmuggling, "batch_http_smuggling"}
		}
		if hasToken(target, "/batch") && hasCompactJSONMethodDelete(body) {
			return scalarProof{ClassHTTPSmuggling, "batch_method_delete"}
		}
	}

	if len(body) > 0 {
		if firstResp := seekToken(body, "http/1.1 200"); firstResp >= 0 && seekToken(body[firstResp+12:], "http/1.1 200") >= 0 {
			return scalarProof{ClassHTTPSmuggling, "double_http_response_queue"}
		}
		if hasToken(ctHdr, "multipart/") || hasToken(body, "content-disposition: form-data;") {
			if mp := multipartDuplicateAuthorityProof(body); mp.family != "" {
				return mp
			}
			if teCount > 0 && hasToken(firstTE, "chunked") && sliceHasPrefixASCII(trimLeftWS(body), "--") {
				return scalarProof{ClassHTTPSmuggling, "chunked_multipart_missing_size"}
			}
			if hasToken(ctHdr, "boundary=--") && (hasToken(head, "boundary=--\r") || hasToken(head, "boundary=--\n") ||
				sliceHasSuffixASCII(ctHdr, "boundary=--") || hasToken(head, `boundary=--"`)) {
				return scalarProof{ClassHTTPSmuggling, "multipart_dash_boundary"}
			}
			if hasRecordMultipartBoundaryAnomaly(ctHdr, body) {
				return scalarProof{ClassHTTPSmuggling, "multipart_boundary_mismatch"}
			}
		}
		if tb := trimScalar(body); len(tb) >= 8 && len(tb) <= maxProofBytes && tb[0] == '{' {
			if jp := structuredArgument(tb); jp.family != "" {
				return jp
			}
			if jp := jsonParserDifferential(tb, true); jp.family != "" {
				return jp
			}
		}
		if hp := hppAssignmentListProofMode(body, false, true); hp.family != "" {
			return hp
		}
		if teCount > 0 && hasToken(firstTE, "chunked") {
			if cp := inspectRecordChunkedBody(body, declaredTrailers[:nTrailers]); cp.family != "" {
				return cp
			}
		} else if teCount > 0 && eqFoldASCII(firstTE, "identity") && (seekToken(body, "\r\n0\r\n\r\n") >= 0 || seekToken(body, "\n0\n\n") >= 0) {
			return scalarProof{ClassHTTPSmuggling, "identity_te_with_chunks"}
		} else {
			if clCount == 0 {
				if hasSmuggledRequestOrRedirectInBody(body) {
					return scalarProof{ClassHTTPSmuggling, "unframed_embedded_request"}
				}
			} else if firstCL == 0 && len(trimScalar(body)) > 0 && !sliceHasPrefixASCII(trimLeftWS(body), "x-r") {
				return scalarProof{ClassHTTPSmuggling, "cl_zero_nonempty_body"}
			} else if len(body) > firstCL {
				if hasSmuggledRequestOrRedirectInBody(body[firstCL:]) || hasSmuggledRequestOrRedirectInBody(body) ||
					(!sliceHasPrefixASCII(trimLeftWS(body[firstCL:]), "x-r") &&
						(hasToken(body, "role=admin") || hasToken(body, "admin=1") || hasToken(body, "admin=true"))) {
					return scalarProof{ClassHTTPSmuggling, "cl_surplus_embedded_request"}
				}
			} else if firstCL >= len(body)+32 && len(trimScalar(body)) > 0 {
				return scalarProof{ClassHTTPSmuggling, "cl_truncated_desync"}
			}
		}
	}
	return scalarProof{}
}

func isSingleQueryMethodOverride(qs []byte) bool {
	count := 0
	overrideHit := false
	rem := qs
	for len(rem) > 0 {
		seg, tail, more := takeOperand(rem, '&')
		k, v, ok := takeOperand(seg, '=')
		if ok && (eqFoldASCII(k, "_method") || eqFoldASCII(k, "method")) {
			count++
			if eqFoldASCII(v, "delete") || eqFoldASCII(v, "put") || eqFoldASCII(v, "patch") {
				overrideHit = true
			}
		}
		if !more {
			break
		}
		rem = tail
	}
	return count == 1 && overrideHit
}

func isCriticalFoldedHeaderKey(k []byte) bool {
	return eqFoldASCII(k, "transfer-encoding") || eqFoldASCII(k, "content-length") ||
		eqFoldASCII(k, "content-type") || eqFoldASCII(k, "x-api-key") ||
		eqFoldASCII(k, "host") || eqFoldASCII(k, "authorization") || eqFoldASCII(k, "proxy-authorization") ||
		eqFoldASCII(k, "cookie") || eqFoldASCII(k, "x-http-method-override") ||
		eqFoldASCII(k, "x-method-override") || eqFoldASCII(k, "x-http-method") ||
		eqFoldASCII(k, "x-original-url") || eqFoldASCII(k, "x-rewrite-url") || eqFoldASCII(k, "x-forwarded-host")
}

func isStandardMorphemeEnvelopeMethod(m []byte) bool {
	return eqFoldASCII(m, "post") || eqFoldASCII(m, "put") || eqFoldASCII(m, "patch") ||
		eqFoldASCII(m, "get") || eqFoldASCII(m, "delete")
}

func hasRawTEAnomaly(vRaw []byte) bool {
	for _, c := range vRaw {
		if c < 0x20 {
			return true
		}
	}
	return sliceHasPrefixASCII(vRaw, "  ") || (len(vRaw) > 0 && vRaw[len(vRaw)-1] == ' ')
}

func isContradictoryAcceptPair(accepts [][]byte) bool {
	hasHTML, hasJSON := false, false
	for _, a := range accepts {
		if seekToken(a, "*/*") >= 0 {
			return false
		}
		if hasToken(a, "text/html") {
			hasHTML = true
		}
		if hasToken(a, "application/json") {
			hasJSON = true
		}
	}
	return hasHTML && hasJSON
}

func hasCompactJSONMethodDelete(b []byte) bool {
	return hasCompactPair(b, `"method":`, `"delete"`)
}

func inspectRecordChunkedBody(body []byte, declaredTrailers [][]byte) scalarProof {
	if len(body) >= 1 && (body[0] == '\r' || body[0] == '\n' || body[0] == ' ' || body[0] == '\t') {
		return scalarProof{ClassHTTPSmuggling, "chunk_leading_whitespace"}
	}
	if idxEnd := seekToken(body, "0\r\n\r\n"); idxEnd >= 0 && len(trimScalar(body[idxEnd+5:])) > 0 {
		return scalarProof{ClassHTTPSmuggling, "chunk_trailing_surplus"}
	}
	if findByte(body, '\r') < 0 && seekToken(body, "\n0\n") >= 0 {
		return scalarProof{ClassHTTPSmuggling, "chunk_bare_lf"}
	}
	firstLn, _, _ := takeOperand(body, '\n')
	if len(firstLn) > 0 && firstLn[len(firstLn)-1] == '\r' {
		firstLn = firstLn[:len(firstLn)-1]
	}
	szPart, _, hasSemi := takeOperand(firstLn, ';')
	szTrim := trimScalar(szPart)
	if !hasSemi && len(szPart) != len(szTrim) {
		return scalarProof{ClassHTTPSmuggling, "chunk_size_whitespace"}
	}
	if len(szTrim) == 0 || !isHexSlice(szTrim) || len(szTrim) >= 8 || (len(szTrim) >= 2 && szTrim[0] == '0' && szTrim[1] == '0') {
		return scalarProof{ClassHTTPSmuggling, "chunk_size_obfuscated"}
	}
	if seekToken(body, "\n00\r\n") >= 0 || seekToken(body, "\n00\n") >= 0 {
		return scalarProof{ClassHTTPSmuggling, "chunk_double_zero_term"}
	}
	if hasSemi {
		return scalarProof{ClassHTTPSmuggling, "chunk_extension_smuggling"}
	}
	if hasSmuggledRequestOrRedirectInBody(body) {
		return scalarProof{ClassHTTPSmuggling, "chunked_embedded_request"}
	}
	// Scan for terminal 0 chunk extensions or trailers
	rem := body
	atZero := false
	for lines := 0; len(rem) > 0 && lines < 48; lines++ {
		ln, tail, more := takeOperand(rem, '\n')
		if len(ln) > 0 && ln[len(ln)-1] == '\r' {
			ln = ln[:len(ln)-1]
		}
		if !atZero {
			if string(ln) == "0" {
				atZero = true
			} else if len(ln) > 2 && ln[0] == '0' && ln[1] == ';' {
				return scalarProof{ClassHTTPSmuggling, "last_chunk_extension"}
			}
		} else {
			if len(ln) == 0 {
				break
			}
			tk, _, colon := takeOperand(ln, ':')
			tk = trimScalar(tk)
			if !colon {
				if isSimpleRecordHeaderName(tk) {
					return scalarProof{ClassHTTPSmuggling, "chunk_malformed_trailer"}
				}
				break
			}
			if isForbiddenTrailerNameBytes(tk) {
				return scalarProof{ClassHTTPSmuggling, "chunk_forbidden_trailer"}
			}
			declared := false
			for _, dt := range declaredTrailers {
				if eqFoldASCII(tk, string(dt)) {
					declared = true
					break
				}
			}
			if !declared {
				return scalarProof{ClassHTTPSmuggling, "chunk_undeclared_trailer"}
			}
		}
		if !more {
			break
		}
		rem = tail
	}
	// Reassemble small chunked entity (<= 512B) to inspect split attack payload
	var cbuf [512]byte
	cn := 0
	crem := body
	for steps := 0; steps < 16 && len(crem) > 0; steps++ {
		cln, ctail, ok := takeOperand(crem, '\n')
		if !ok {
			break
		}
		if len(cln) > 0 && cln[len(cln)-1] == '\r' {
			cln = cln[:len(cln)-1]
		}
		cln = trimScalar(cln)
		if len(cln) == 0 || !isHexSlice(cln) || len(cln) > 4 {
			break
		}
		csz := 0
		for _, hc := range cln {
			csz = (csz << 4) | int(decodeHexNibble(hc))
		}
		if csz == 0 || csz > len(ctail) || cn+csz > len(cbuf) {
			break
		}
		cn += copy(cbuf[cn:], ctail[:csz])
		after := ctail[csz:]
		if len(after) > 0 && after[0] == '\r' {
			after = after[1:]
		}
		if len(after) > 0 && after[0] == '\n' {
			after = after[1:]
		}
		crem = after
	}
	if cn >= 3 {
		reassembled := trimScalar(cbuf[:cn])
		if sliceHasPrefixASCII(reassembled, "<script") || sliceHasPrefixASCII(reassembled, ";id") ||
			sliceHasPrefixASCII(reassembled, `{"cmd":`) {
			return scalarProof{ClassHTTPSmuggling, "chunked_split_payload"}
		}
	}
	return scalarProof{}
}

func seekUnquotedBoundaryParam(ctHdr []byte) ([]byte, bool) {
	inQuote := byte(0)
	for i := 0; i < len(ctHdr); i++ {
		c := ctHdr[i]
		if inQuote != 0 {
			if c == '\\' && i+1 < len(ctHdr) {
				i++
				continue
			}
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			continue
		}
		if i+9 <= len(ctHdr) && sliceHasPrefixASCII(ctHdr[i:], "boundary=") &&
			(i == 0 || ctHdr[i-1] == ';' || ctHdr[i-1] == ' ' || ctHdr[i-1] == '\t') {
			return ctHdr[i+9:], true
		}
	}
	return nil, false
}

// Match the bounded delimiter accepted by the HTTP multipart reader.
const maxMultipartBoundaryBytes = 514

func hasRecordMultipartBoundaryAnomaly(ctHdr, body []byte) bool {
	bRaw, hasBnd := seekUnquotedBoundaryParam(ctHdr)
	if !hasBnd {
		return false
	}
	bVal := trimLeftWS(bRaw)
	if len(bVal) == 0 {
		return true
	}
	var bnd []byte
	if bVal[0] == '"' {
		qEnd := findByte(bVal[1:], '"')
		if qEnd <= 0 {
			return true
		}
		bnd = bVal[1 : 1+qEnd]
	} else {
		end := len(bVal)
		for i, c := range bVal {
			if c == ';' {
				end = i
				break
			}
			if c == ' ' || c == '\t' {
				return true
			}
		}
		bnd = trimScalar(bVal[:end])
	}
	if len(bnd) == 0 || len(bnd) > maxMultipartBoundaryBytes {
		return true
	}
	if len(bnd) > 70 {
		// An unusually long delimiter is only a framing witness when
		// the declaration and actual delimiter lines disagree. The HTTP
		// reader still parses each part and reports incomplete coverage.
		end := len(body)
		if end >= 2 && string(body[end-2:]) == "\r\n" {
			end -= 2
		}
		width := 2 + len(bnd)
		if end < 2*width+6 {
			return true
		}
		closeAt := end - 2 - width
		return string(body[:2]) != "--" || string(body[2:width]) != string(bnd) ||
			string(body[width:width+2]) != "\r\n" || string(body[closeAt-2:closeAt]) != "\r\n" ||
			string(body[closeAt:end-2]) != string(body[:width]) || string(body[end-2:end]) != "--"
	}
	var markerBuf [80]byte
	markerBuf[0], markerBuf[1] = '-', '-'
	for i := 0; i < len(bnd); i++ {
		markerBuf[2+i] = asciiLowerLUT[bnd[i]]
	}
	mLen := 2 + len(bnd)
	marker := string(markerBuf[:mLen])
	if !hasToken(body, marker) && sliceHasPrefixASCII(trimLeftWS(body), "--") {
		return true
	}
	copy(markerBuf[mLen:], "--")
	closeMarker := string(markerBuf[:mLen+2])
	if cIdx := seekToken(body, closeMarker); cIdx >= 0 {
		epilogue := trimScalar(body[cIdx+len(closeMarker):])
		if len(epilogue) > 0 && !sliceHasPrefixASCII(epilogue, "x-r") {
			if hasToken(epilogue, marker) || sliceHasPrefixASCII(epilogue, "' or ") {
				return true
			}
		}
	}
	if mIdx := seekToken(body, marker); mIdx > 0 {
		preamble := trimScalar(body[:mIdx])
		if sliceHasPrefixASCII(preamble, "<script") {
			return true
		}
	}
	return false
}
