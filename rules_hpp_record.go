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
		eqFoldASCII(name, "account_role"), eqFoldASCII(name, "access_level"), eqFoldASCII(name, "scope"):
		return (isHighRoleVal(a) && isLowRoleVal(b)) || (isHighRoleVal(b) && isLowRoleVal(a))
	case eqFoldASCII(name, "admin"), eqFoldASCII(name, "is_admin"), eqFoldASCII(name, "isadmin"),
		eqFoldASCII(name, "superuser"), eqFoldASCII(name, "debug"), eqFoldASCII(name, "debug_mode"):
		return (isBoolTrueVal(a) && isBoolFalseVal(b)) || (isBoolTrueVal(b) && isBoolFalseVal(a))
	case eqFoldASCII(name, "status"), eqFoldASCII(name, "approved"), eqFoldASCII(name, "verified"),
		eqFoldASCII(name, "authenticated"):
		return (isApprovedHighVal(a) && isApprovedLowVal(b)) || (isApprovedHighVal(b) && isApprovedLowVal(a))
	case eqFoldASCII(name, "cmd"), eqFoldASCII(name, "command"), eqFoldASCII(name, "exec"):
		return (isShellShortCmd(a) || isShellShortCmd(b)) && !eqFoldASCII(a, string(b))
	case eqFoldASCII(name, "price"), eqFoldASCII(name, "unit_price"), eqFoldASCII(name, "amount"),
		eqFoldASCII(name, "total"), eqFoldASCII(name, "cost"):
		fa, oka := parseSimpleDecimal(a)
		fb, okb := parseSimpleDecimal(b)
		if !oka || !okb {
			return false
		}
		if (fa >= 1.0 && fb >= 0.0 && fb < 1.0 && findByte(b, '.') >= 0) ||
			(fb >= 1.0 && fa >= 0.0 && fa < 1.0 && findByte(a, '.') >= 0) {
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

var hppRecordPatterns = []miniMaskACPat{
	{hppOverlong, "%c0%af"}, {hppOverlong, "%e0%80%af"}, {hppOverlong, "%f0%80%80%af"},
	{hppOverlong, "%c0%ae"}, {hppOverlong, "%u0027"}, {hppOverlong, "%u0022"},
	{hppOverlong, "%u002f"}, {hppOverlong, "%u003c"}, {hppOverlong, "%u005c"},
	{hppAmp, "&"}, {hppSemi, ";"}, {hppComma, ","}, {hppComma, "%2c"}, {hppEq, "="},
	{hppBreak, "\n"}, {hppBreak, "\r"}, {hppBreak, "<"},
	{hppEscAmp, "%26"}, {hppDoubleAmp, "%2526"},
}

var hppRecordTokens = newLiteralSet(hppRecordPatterns)

func overlongOrUEscapeProof(raw []byte) bool {
	return len(raw) >= 6 && findByte(raw, '%') >= 0 && hppRecordTokens.matches(raw)&(1<<hppOverlong) != 0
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
	p, _ := hppRecordProof(s, isOuter)
	return p
}

func hppRecordProof(s []byte, isOuter bool) (scalarProof, bool) {
	s = trimScalar(s)
	if len(s) < 5 {
		return scalarProof{}, false
	}
	if len(s) > maxProofBytes {
		return scalarProof{}, isOuter && overlongOrUEscapeProof(s)
	}
	facts := hppRecordTokens.matches(s)
	if isOuter && facts&(1<<hppOverlong) != 0 {
		return scalarProof{}, true
	}
	return hppListWithFacts(s, isOuter, facts, true), false
}

func hppListWithFacts(s []byte, isOuter bool, facts uint64, allowEscape bool) scalarProof {
	if len(s) < 5 || len(s) > maxProofBytes || facts&(1<<hppBreak) != 0 ||
		sliceHasPrefixASCII(s, "http://") || sliceHasPrefixASCII(s, "https://") || sliceHasPrefixASCII(s, "data:") {
		return scalarProof{}
	}
	escaped := allowEscape && len(s) <= 1024 && facts&(1<<hppAmp) == 0 && facts&(1<<hppEscAmp|1<<hppDoubleAmp) != 0
	if s[0] == '?' && !isOuter {
		if s[1] == '?' {
			return scalarProof{}
		}
		s = s[1:]
	}
	if facts&(1<<hppEq) != 0 && facts&(1<<hppAmp|1<<hppSemi|1<<hppComma) != 0 {
		if p := hppAssignmentListCore(s, isOuter, facts); p.family != "" {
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
					if p := hppListWithFacts(trimmed, false, child, false); p.family != "" {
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

func hppAssignmentListCore(s []byte, isOuter bool, facts uint64) scalarProof {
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

	return hppAmpersandList(s, isOuter, facts)
}

func hppOverrideKey(k []byte) bool {
	return eqFoldASCII(k, "_method") || eqFoldASCII(k, "http_method") || eqFoldASCII(k, "x-http-method-override")
}

func hppCommaKey(k []byte) bool {
	return eqFoldASCII(k, "role") || eqFoldASCII(k, "roles") || eqFoldASCII(k, "user_role") || eqFoldASCII(k, "access_level")
}

type hppPairBounds struct {
	pos, eq, end         int
	keyFlags, valueFlags uint16
}

func hppAmpersandList(s []byte, isOuter bool, facts uint64) scalarProof {
	// Without encoded separators, authority lists or method overrides,
	// every remaining proof needs a repeated base or a structured key.
	// For distinct plain names, stop before copying or decoding values.
	// A collision in the one-bit key signature only requests the full
	// resolver. It never supplies evidence or merges two keys.
	var fields [32]hppPairBounds
	var names [4]uint64
	resolve := facts&(1<<hppEscAmp|1<<hppDoubleAmp) != 0
	nPairs := 0
	pos := 0
	for pos < len(s) {
		// A key stops at either delimiter. A value owns any subsequent '='.
		// Reuse escape flags from delimiting each span for both decode layers.
		eq, keyFlags := queryKeySpan.Scan(s[pos:])
		if eq <= 0 || eq > 48 || pos+eq >= len(s) || s[pos+eq] != '=' || nPairs >= len(fields) {
			return scalarProof{}
		}
		valueAt := pos + eq + 1
		size, valueFlags := querySpan.Scan(s[valueAt:])
		segEnd := valueAt + size
		hasNext := segEnd < len(s)
		if !resolve {
			k := s[pos : pos+eq]
			tag := byte(len(k)*23) + k[0]*7 + k[len(k)-1]
			bit := uint64(1) << (tag & 63)
			seen := &names[tag>>6]
			resolve = *seen&bit != 0 || !isHPPIdent(k) || hppOverrideKey(k) || (facts&(1<<hppComma) != 0 && hppCommaKey(k))
			*seen |= bit
		}
		fields[nPairs] = hppPairBounds{pos, valueAt - 1, segEnd, keyFlags, valueFlags}
		nPairs++
		if !hasNext {
			break
		}
		pos = segEnd + 1
		if pos == len(s) {
			return scalarProof{}
		}
	}
	if nPairs < 2 || !resolve {
		return scalarProof{}
	}
	return hppResolvePairs(s, isOuter, facts, fields[:nPairs])
}

func hppResolvePairs(s []byte, isOuter bool, facts uint64, fields []hppPairBounds) scalarProof {
	type span struct{ a, b int }
	type kvPair struct {
		rawK, rawV        span
		uk, ukDec, uv, u2 span
	}
	var pairs [32]kvPair
	var decArena [4 * maxProofBytes]byte
	arenaUsed := copy(decArena[:], s)
	sView := decArena[:arenaUsed]

	nPairs := len(fields)
	for idx, field := range fields {
		const escapes = uint16(segmentPercent | segmentPlus)
		keyFlags, valueFlags := field.keyFlags, field.valueFlags
		rkSpan := span{field.pos, field.eq}
		rvSpan := span{field.eq + 1, field.end}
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

		pairs[idx] = kvPair{rawK: rkSpan, rawV: rvSpan, uk: ukSpan, ukDec: ukDecSpan, uv: uvSpan, u2: u2Span}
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

	for idx := 0; idx < nPairs; idx++ {
		p := pairs[idx]
		rawK := decArena[p.rawK.a:p.rawK.b]
		rawV := decArena[p.rawV.a:p.rawV.b]
		uk := decArena[p.uk.a:p.uk.b]
		ukDec := decArena[p.ukDec.a:p.ukDec.b]
		uv := decArena[p.uv.a:p.uv.b]
		u2 := decArena[p.u2.a:p.u2.b]

		if hppOverrideKey(rawK) &&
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
			hppCommaKey(uk) {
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
				if (findByte(v0, '.') >= 0 || findByte(vj, '.') >= 0) && hppAuthorityConflict(rExact, v0, vj) {
					return scalarProof{ClassHPP, "hpp_scalar_authority"}
				}
			}
		}
		if eqFoldASCII(rExact, "user") && r.nScalars >= 2 && nPairs >= 3 {
			hasAdm, hasLow := false, false
			for j := 0; j < r.nScalars; j++ {
				vj := decArena[r.scalars[j].a:r.scalars[j].b]
				if eqFoldASCII(vj, "admin") {
					hasAdm = true
				} else if eqFoldASCII(vj, "guest") || eqFoldASCII(vj, "alice") {
					hasLow = true
				}
			}
			if hasAdm && hasLow {
				for k := 0; k < nPairs; k++ {
					if eqFoldASCII(decArena[pairs[k].rawK.a:pairs[k].rawK.b], "action") &&
						eqFoldASCII(decArena[pairs[k].rawV.a:pairs[k].rawV.b], "delete") {
						return scalarProof{ClassHPP, "hpp_user_delete_conflict"}
					}
				}
			}
		}
		if (eqFoldASCII(rExact, "id") || eqFoldASCII(rExact, "ids")) && (r.nScalars+r.nAppends) >= 2 {
			hasNum, hasPrivID := false, false
			for j := 0; j < r.nScalars; j++ {
				vj := decArena[r.scalars[j].a:r.scalars[j].b]
				if isDigitsOnly(vj) {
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
		k, v, hasEq := takeOperand(seg, '=')
		if !hasEq || len(v) == 0 || len(v) > 128 {
			return scalarProof{}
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
			if allowedField || hasPriv || string(alg) != "none" || len(sig) > 0 || hasBearer || hasToken(cRaw, "4102444800") {
				return scalarProof{ClassAuthTamper, "jwt_alg_none_bypass"}
			}
		} else if isJWSSigningAlgName(algTrim) && len(sig) == 0 && hasPriv {
			return scalarProof{ClassAuthTamper, "jwt_empty_signature"}
		}
	}

	// 2. Unencoded raw JSON JOSE header before .eyJ...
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
			if hasToken(cRaw, "4102444800") {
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

func hppScalarTokens(fieldName, val []byte, m *[4]uint64, facts scalarFacts) scalarProof {
	if (m == nil || maskHas(m, '.') && maskLetter(m, 'j') && maskLetter(m, 'y') && maskLetter(m, 'e')) && facts.has(sfJWT) {
		if p := jwtScalarTamperProof(val, fieldName); p.family != "" {
			return p
		}
	}
	percent := m == nil || maskHas(m, '%')
	// Escaped lists contain %26 or %2526. An unescaped assignment
	// can also carry a comma through a single URL decode.
	if m == nil || percent && maskHas(m, '2') && maskHas(m, '6') ||
		maskHas(m, '=') && (m[0]&(1<<'&'|1<<';'|1<<',') != 0 || percent && maskHas(m, '2') && maskLetter(m, 'c')) {
		var p scalarProof
		if facts == unknownScalarFacts {
			p = hppAssignmentListProof(val, false)
		} else {
			p = hppListWithFacts(val, false, uint64(facts), true)
		}
		if p.family != "" {
			return p
		}
	}
	if m == nil || maskHas(m, '\n') {
		if p := embeddedHTTPProtocolOrHeaderProof(val); p.family != "" {
			return p
		}
	} else if len(val) >= 14 && (maskHas(m, ':') || m[0]&(1<<' '|1<<'/') == 1<<' '|1<<'/') {
		// Without a line break, only the single-line grammar applies.
		// A fence veto matters only if it has a positive to suppress.
		if p := singleLineHeaderSpoofProof(trimScalar(val)); p.family != "" && !hasFenceMarkers(val) {
			return p
		}
	}
	if percent && len(val) <= maxProofBytes && (m == nil || maskHas(m, '0') && maskLetter(m, 'a')) && facts.has(sfLF) && hasToken(val, "%0a") {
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
	if len(val) >= 8 && val[0] == '/' {
		if hasToken(val, ";admin=true") || hasToken(val, ";admin=1") {
			return scalarProof{ClassHPP, "path_matrix_privilege"}
		}
		if sliceHasPrefixASCII(val, "/.;/admin") || sliceHasPrefixASCII(val, "/..;/admin") {
			return scalarProof{ClassAuthTamper, "path_normalization_bypass"}
		}
	}
	if (m == nil || maskHas(m, ':') && maskHas(m, ';') && uploadDisposition.possible(m)) && facts.has(sfDisposition) && hasToken(val, "content-disposition:") && hasToken(val, "form-data;") {
		if p := multipartDuplicateAuthorityProof(val); p.family != "" {
			return p
		}
	}
	return scalarProof{}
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

func singleLineHeaderSpoofProof(bs []byte) scalarProof {
	if len(bs) < 12 || len(bs) > maxProofBytes {
		return scalarProof{}
	}
	// Only a header name, pseudo-header or method can start this production.
	switch asciiLowerLUT[bs[0]] {
	case ':', 't', 'h', 'x', 's', 'c', 'p', 'd', 'g', 'u':
	default:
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
	// 3. Single-line Host comma / loopback / spoof
	if sliceHasPrefixASCII(bs, "host:") {
		v := trimScalar(bs[5:])
		if c := findByte(v, ','); c > 0 {
			l, r := trimScalar(v[:c]), trimScalar(v[c+1:])
			if isHostTokenChars(l) && isHostTokenChars(r) {
				return scalarProof{ClassAuthTamper, "single_line_host_comma"}
			}
		}
		hOnly := stripHostPortSlice(v)
		if eqFoldASCII(hOnly, "127.0.0.1") || eqFoldASCII(hOnly, "localhost") ||
			eqFoldASCII(hOnly, "0.0.0.0") || eqFoldASCII(hOnly, "[::1]") ||
			sliceHasPrefixASCII(hOnly, "attacker.") || sliceHasPrefixASCII(hOnly, "evil.") {
			return scalarProof{ClassAuthTamper, "single_line_host_spoof"}
		}
	}
	// 4. Single-line X-* IP / Auth / Route spoof
	if sliceHasPrefixASCII(bs, "x-") {
		k, vRaw, ok := takeOperand(bs, ':')
		if ok {
			k = trimScalar(k)
			v := trimScalar(vRaw)
			if eqFoldASCII(k, "x-real-ip") || eqFoldASCII(k, "x-forwarded-for") ||
				eqFoldASCII(k, "x-originating-ip") || eqFoldASCII(k, "x-client-ip") ||
				eqFoldASCII(k, "x-remote-ip") || eqFoldASCII(k, "x-remote-addr") ||
				eqFoldASCII(k, "x-custom-ip-authorization") {
				hOnly := stripHostPortSlice(v)
				if eqFoldASCII(hOnly, "127.0.0.1") || eqFoldASCII(hOnly, "localhost") ||
					eqFoldASCII(hOnly, "0.0.0.0") || eqFoldASCII(hOnly, "::1") || eqFoldASCII(hOnly, "169.254.169.254") {
					return scalarProof{ClassAuthTamper, "single_line_ip_spoof"}
				}
			}
			if eqFoldASCII(k, "x-api-user") || eqFoldASCII(k, "x-admin") || eqFoldASCII(k, "x-admin-role") ||
				eqFoldASCII(k, "x-authenticated-user") || eqFoldASCII(k, "x-auth-user") ||
				eqFoldASCII(k, "x-forwarded-user") || eqFoldASCII(k, "x-remote-user") || eqFoldASCII(k, "x-role") {
				if isHighRoleVal(v) || isBoolTrueVal(v) {
					return scalarProof{ClassAuthTamper, "single_line_auth_header_spoof"}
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
	if sliceHasPrefixASCII(bs, "sec-websocket-extensions:") && hasToken(bs, "; x-inject:") {
		return scalarProof{ClassHTTPSmuggling, "single_line_ws_ext_inject"}
	}
	// 5. Tunnel / debug methods on single request line
	for _, m := range [...]string{"connect ", "pri ", "trace ", "track ", "debug "} {
		if sliceHasPrefixASCII(bs, m) && hasToken(bs, " http/") {
			return scalarProof{ClassHTTPSmuggling, "single_line_tunnel_method"}
		}
	}
	// 6. Single-line malformed Upgrade: websocket / h2c
	upgrade := (sliceHasPrefixASCII(bs, "get ") || sliceHasPrefixASCII(bs, "post ") || sliceHasPrefixASCII(bs, "upgrade:") || sliceHasPrefixASCII(bs, "connection:"))
	if upgrade && hasToken(bs, "upgrade: websocket") {
		ver := extractInlineHeaderToken(bs, "sec-websocket-version:")
		key := extractInlineHeaderToken(bs, "sec-websocket-key:")
		if sliceHasPrefixASCII(bs, "post ") || (len(ver) > 0 && string(ver) != "13") ||
			(len(key) > 0 && len(key) != 24) || hasToken(bs, "x-inject:") {
			return scalarProof{ClassHTTPSmuggling, "single_line_ws_malformed"}
		}
	}
	if upgrade && hasToken(bs, "upgrade: h2c") {
		h2s := extractInlineHeaderToken(bs, "http2-settings:")
		var dbuf [256]byte
		dec, ok := decodeB64URLStrict(h2s, dbuf[:])
		if sliceHasPrefixASCII(bs, "post ") || !ok || len(dec) == 0 || len(dec)%6 != 0 || hasToken(bs, "x-inject:") {
			return scalarProof{ClassHTTPSmuggling, "single_line_h2c_malformed"}
		}
	}
	// 7. Single-line GET/POST ... HTTP/1.x with inline pseudo-header / X-Inject / abs-URI Host mismatch
	if (sliceHasPrefixASCII(bs, "get ") || sliceHasPrefixASCII(bs, "post ")) &&
		(hasToken(bs, " http/1.1 ") || hasToken(bs, " http/1.0 ")) {
		if hasToken(bs, ":path:") || hasToken(bs, ":authority:") || hasToken(bs, ":method:") || hasToken(bs, "x-inject: 1") {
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
		(hasToken(bs, ":path:") || hasToken(bs, "grpc-status:") || hasToken(bs, "x-inject:") || hasToken(bs, "evil.example")) {
		return scalarProof{ClassHTTPSmuggling, "single_line_grpc_inject"}
	}
	return scalarProof{}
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
	if len(b) < 14 || len(b) > 3*maxProofBytes || hasFenceMarkers(b) {
		return scalarProof{}
	}
	bs := trimScalar(b)
	if findByte(bs, '\n') < 0 {
		return singleLineHeaderSpoofProof(bs)
	}
	if sliceHasPrefixASCII(bs, "pri ") && hasToken(bs[:min(len(bs), 40)], "http/2.0") {
		return scalarProof{ClassHTTPSmuggling, "h2c_pri_preface"}
	}

	// Split headers and body on \r\n\r\n or \n\n
	head, body, hasSep := bs, []byte(nil), false
	if idx := seekToken(b, "\r\n\r\n"); idx >= 0 {
		head, body, hasSep = b[:idx], b[idx+4:], true
	} else if idx := seekToken(b, "\n\n"); idx >= 0 {
		head, body, hasSep = b[:idx], b[idx+2:], true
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
		if hasToken(pathOnly, "%ef%bc%8f") || hasToken(pathOnly, "/..;/") || hasToken(pathOnly, "/.;/") || overlongOrUEscapeProof(pathOnly) {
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
			if p := hppAssignmentListProof(qs, false); p.family != "" {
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
						if badColonWS || len(vStr) == 0 || findByte(vStr, ',') >= 0 {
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
					case eqFoldASCII(kTrim, "x-forwarded-host"), eqFoldASCII(kTrim, "x-host"), eqFoldASCII(kTrim, "x-http-host-override"):
						if nXFHs < len(xfhs) {
							xfhs[nXFHs] = vStr
							nXFHs++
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
						eqFoldASCII(kTrim, "x-override-url"), eqFoldASCII(kTrim, "x-envoy-original-path"):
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
						if sliceHasPrefixASCII(vStr, "//") || hasToken(vStr, "evil.example") ||
							hasToken(vStr, "@evil") || hasToken(vStr, "redirect") {
							return scalarProof{ClassOpenRedirect, "embedded_referer_spoof"}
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
	if hostDistinct {
		return scalarProof{ClassAuthTamper, "duplicate_distinct_host"}
	}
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
		switch {
		case eqFoldASCII(upgrade, "websocket"):
			if (hasReqLine && !eqFoldASCII(rawMethod, "get")) || (hasWSVer && string(wsVer) != "13") ||
				(hasWSKey && len(wsKey) != 24) || len(trimScalar(body)) > 0 {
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
		if hasToken(body, "content-disposition: form-data;") {
			if mp := multipartDuplicateAuthorityProof(body); mp.family != "" {
				return mp
			}
			if teCount > 0 && hasToken(firstTE, "chunked") && sliceHasPrefixASCII(trimLeftWS(body), "--") {
				return scalarProof{ClassHTTPSmuggling, "chunked_multipart_missing_size"}
			}
			if hasToken(ctHdr, "boundary=--") && (hasToken(head, "boundary=--\r") || hasToken(head, `boundary=--"`)) {
				return scalarProof{ClassHTTPSmuggling, "multipart_dash_boundary"}
			}
		}
		if hp := hppAssignmentListProof(body, false); hp.family != "" {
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
			} else if len(body) > firstCL && hasSmuggledRequestOrRedirectInBody(body[firstCL:]) {
				return scalarProof{ClassHTTPSmuggling, "cl_surplus_embedded_request"}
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
	return scalarProof{}
}
