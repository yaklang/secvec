package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// httpProtocolFacts accumulates HTTP request/response protocol-level evidence
// strictly from single-pass minirehs FieldResult facts (Exact tokens,
// PropertyIdentity roles/classes/marks, and projected 128d field vectors)
// without re-scanning raw bytes or running string-matching header dissectors.
type jsonKeySlot struct {
	scopeID  int32
	normHash uint64
	valHash  uint64
	valLen   int32
	flags    uint16
	normLen  uint16
}

const (
	jsonKeyFlagEscaped uint16 = 1 << iota
	jsonKeyFlagPadded
	jsonKeyFlagSensitive
	jsonKeyFlagAuth
	jsonKeyFlagHasVal
)

type httpProtocolFacts struct {
	request               httpRequestEvidence
	response              httpResponseEvidence
	method                string
	smuggling             HTTPSmugglingFlags
	trust                 HTTPTrustHeaderFlags
	framingConflict       bool
	sawContentType        bool
	opaqueDash            bool
	trustConflictAlert    bool
	methodOverrideMut     bool
	hostCount             int
	firstHostHash         uint64
	hostDomainHash        uint32
	xfhSet                bool
	xfhHostHash           uint64
	absURIHostSet         bool
	absURIHostHash        uint64
	clCount               int
	teCount               int
	teChunked             int
	authCount             int
	proxyAuthCount        int
	routeOverrideCount    int
	ipTrustCount          int
	cookieFragments       int
	cookieAnomalies       int
	cookieDuplicates      int
	cookieNamesIncomplete bool
	curPartFnScript       bool
	curPartFnSafe         bool
	curPartCTDisguise     bool
	curPartCTExec         bool
	uploadBehavior        bool
	jsonSeen              bool
	jsonSawHeaders        bool
	jsonSawBody           bool
	jsonPendingCL         bool
	jsonPendingTE         bool
	jsonTupleExpectCL     bool
	jsonTupleExpectTE     bool
	jsonHaveCL            bool
	jsonHaveTE            bool
	jsonSmuggle           bool
	jsonParserDiff        bool
	jsonAuthTamper        bool
	jsonNoSQLOp           bool
	jsonRootScope         int32
	jsonRootScopeSet      bool
	jsonPendingNoSQLOp    uint8 // 1=$ne, 2=$gt/$gte/$lt/$lte/$nin, 3=$regex
	jsonPendingNoSQLScope int32
	jsonHeadersParent     int
	jsonPendingCLPar      int
	jsonPendingTEPar      int
	jsonFirstCL           int64
	jsonKeyCount          int
	jsonCurIdx            int
	jsonCurScope          int32
	jsonDupIdx            int
	jsonDupScope          int32
	jsonDupFlags          uint16
}

func eqFoldTrimJSONKey(s, want string) bool {
	i, j := 0, len(s)
	for i < j && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	for j > i && (s[j-1] == ' ' || s[j-1] == '\t') {
		j--
	}
	if j-i != len(want) {
		return false
	}
	for k := 0; k < len(want); k++ {
		c := s[i+k]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != want[k] {
			return false
		}
	}
	return true
}

func parseStrictJSONSignedInt(s string) (int64, bool) {
	if len(s) == 0 || len(s) > 20 {
		return 0, false
	}
	neg := false
	i := 0
	if s[0] == '-' {
		neg = true
		i = 1
		if i >= len(s) {
			return 0, false
		}
	}
	var n int64
	for ; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		if n > (1<<62)/10 {
			return 0, false
		}
		n = n*10 + int64(c-'0')
	}
	if neg {
		return -n, true
	}
	return n, true
}

func (p *httpProtocolFacts) recordJSONCL(val string) {
	if n, ok := parseStrictJSONSignedInt(val); ok {
		if n < 0 {
			p.jsonSmuggle = true
		} else if p.jsonHaveCL && n != p.jsonFirstCL {
			p.jsonSmuggle = true
		}
		p.jsonHaveCL = true
		p.jsonFirstCL = n
		if p.jsonHaveTE {
			p.jsonSmuggle = true
		}
		return
	}
	if len(val) > 0 && val != "null" && val != "true" && val != "false" {
		p.jsonSmuggle = true
	}
}

func fnv1aString(s string) uint64 {
	const (
		offset64 uint64 = 14695981039346656037
		prime64  uint64 = 1099511628211
	)
	h := offset64
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= prime64
	}
	return h
}

func normAuthorityHostHash(s string) (full uint64, domain30 uint32, ok bool) {
	i, j := 0, len(s)
	for i < j && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	for j > i && (s[j-1] == ' ' || s[j-1] == '\t') {
		j--
	}
	if i >= j {
		return 0, 0, false
	}
	auth := s[i:j]
	// Strip default :80 / :443 port and trailing dot for host comparison.
	host := auth
	if auth[0] != '[' {
		if colon := findStringByte(auth, ':'); colon > 0 {
			port := auth[colon+1:]
			if port == "80" || port == "443" {
				auth = auth[:colon]
			}
			host = auth[:colon]
		}
	}
	if len(host) > 1 && host[len(host)-1] == '.' {
		host = host[:len(host)-1]
	}
	if len(host) == 0 {
		return 0, 0, false
	}
	const (
		offset64 uint64 = 14695981039346656037
		prime64  uint64 = 1099511628211
	)
	h := offset64
	for k := 0; k < len(auth); k++ {
		c := auth[k]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		h ^= uint64(c)
		h *= prime64
	}
	// Registrable suffix matching sameNavigationDomain().
	suf := host
	if host[0] != '[' {
		lastDot := -1
		for k := len(host) - 1; k >= 0; k-- {
			if host[k] == '.' {
				lastDot = k
				break
			}
		}
		if lastDot > 0 && !(host[len(host)-1] >= '0' && host[len(host)-1] <= '9') {
			prevDot := -1
			for k := lastDot - 1; k >= 0; k-- {
				if host[k] == '.' {
					prevDot = k
					break
				}
			}
			if len(host)-lastDot == 3 && lastDot-prevDot <= 4 && prevDot > 0 {
				p2 := -1
				for k := prevDot - 1; k >= 0; k-- {
					if host[k] == '.' {
						p2 = k
						break
					}
				}
				prevDot = p2
			}
			suf = host[prevDot+1:]
		}
	}
	dh := uint32(2166136261)
	for k := 0; k < len(suf); k++ {
		c := suf[k]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		dh ^= uint32(c)
		dh *= 16777619
	}
	d30 := dh & 0x3fffffff
	if d30 == 0 {
		d30 = 1
	}
	return h, d30, true
}

func findStringByte(s string, b byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == b {
			return i
		}
	}
	return -1
}

func isStrictUnsignedDecimal(s string) bool {
	i, j := 0, len(s)
	for i < j && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	for j > i && (s[j-1] == ' ' || s[j-1] == '\t') {
		j--
	}
	if i >= j || j-i > 18 {
		return false
	}
	for k := i; k < j; k++ {
		if s[k] < '0' || s[k] > '9' {
			return false
		}
	}
	return true
}

func (p *httpProtocolFacts) observeMethodWire(method string) {
	if method == "PRI" || method == "CONNECT" {
		p.smuggling |= HTTPSmuggleTEObfuscated
	}
}

func (p *httpProtocolFacts) observeTargetWire(target string) {
	// Detect absolute-URI target (http://host/... or https://host/...) for Host conflict check.
	var rest string
	if len(target) > 8 && (target[0] == 'h' || target[0] == 'H') {
		if eqFoldTrimJSONKey(target[:7], "http://") {
			rest = target[7:]
		} else if len(target) > 9 && eqFoldTrimJSONKey(target[:8], "https://") {
			rest = target[8:]
		}
	}
	if len(rest) == 0 {
		return
	}
	end := len(rest)
	for k := 0; k < len(rest); k++ {
		if rest[k] == '/' || rest[k] == '?' || rest[k] == '#' {
			end = k
			break
		}
	}
	if end > 0 {
		if h, _, ok := normAuthorityHostHash(rest[:end]); ok {
			p.absURIHostSet = true
			p.absURIHostHash = h
			if p.hostCount > 0 && p.firstHostHash != h {
				p.trust |= HTTPTrustHostAuthorityConflict
				p.trustConflictAlert = true
			}
		}
	}
}

func (p *httpProtocolFacts) observeHeaderValue(propRole ragel.Role, propClass ragel.Class, text string) {
	switch propRole {
	case plans.HeaderContentLength:
		if !isStrictUnsignedDecimal(text) {
			p.smuggling |= HTTPSmuggleCLConflict
			p.framingConflict = true
		}
	case plans.HeaderTransferEncoding:
		if eqFoldTrimJSONKey(text, "chunked") {
			p.teChunked++
		}
	case plans.HeaderHost:
		p.hostCount++
		if h, d30, ok := normAuthorityHostHash(text); ok {
			if p.hostCount == 1 {
				p.firstHostHash = h
				p.hostDomainHash = d30
				if p.xfhSet && p.xfhHostHash != h {
					p.trust |= HTTPTrustHostAuthorityConflict
					p.trustConflictAlert = true
				}
				if p.absURIHostSet && p.absURIHostHash != h {
					p.trust |= HTTPTrustHostAuthorityConflict
					p.trustConflictAlert = true
				}
			} else if p.firstHostHash != h {
				p.trust |= HTTPTrustHostAuthorityConflict
				p.trustConflictAlert = true
			}
		}
	case plans.HeaderTrust:
		kind := plans.TrustHeaderKind(propClass & plans.HeaderTrustKindMask)
		switch kind {
		case plans.TrustHeaderForwardedHost:
			if h, _, ok := normAuthorityHostHash(text); ok {
				p.xfhSet = true
				p.xfhHostHash = h
				if p.hostCount > 0 && p.firstHostHash != h {
					p.trust |= HTTPTrustHostAuthorityConflict
					p.trustConflictAlert = true
				}
			}
		case plans.TrustHeaderMethodOverride:
			if eqFoldTrimJSONKey(text, "trace") || eqFoldTrimJSONKey(text, "connect") {
				p.trust |= HTTPTrustMultiHeaderConflict
				p.trustConflictAlert = true
			} else if eqFoldTrimJSONKey(text, "delete") || eqFoldTrimJSONKey(text, "put") ||
				eqFoldTrimJSONKey(text, "patch") {
				p.methodOverrideMut = true
			}
		}
	}
}

func normalizeJSONKey(s string) (hash uint64, normLen uint16, flags uint16) {
	const (
		offset64 uint64 = 14695981039346656037
		prime64  uint64 = 1099511628211
	)
	m := len(s)
	// Fast path: 99.9% of JSON keys are clean printable ASCII without '\' or leading/trailing ws.
	if m > 0 && s[0] > 0x20 && s[0] < 0x7f && s[m-1] > 0x20 && s[m-1] < 0x7f {
		h := offset64
		fast := true
		for i := 0; i < m; i++ {
			c := s[i]
			if c <= 0x1f || c >= 0x7f || c == '\\' {
				fast = false
				break
			}
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			h ^= uint64(c)
			h *= prime64
		}
		if fast {
			if m > 65535 {
				m = 65535
			}
			return h, uint16(m), 0
		}
	}
	var escaped, padded bool
	i := 0
	for i < m {
		c := s[i]
		if c <= 0x20 || c == 0x7f {
			padded = true
			i++
			continue
		}
		if i+2 < m && ((c == 0xef && s[i+1] == 0xbb && s[i+2] == 0xbf) ||
			(c == 0xe2 && s[i+1] == 0x80 && s[i+2] >= 0x8b && s[i+2] <= 0x8f)) {
			padded = true
			i += 3
			continue
		}
		break
	}
	for m > i {
		c := s[m-1]
		if c <= 0x20 || c == 0x7f {
			padded = true
			m--
			continue
		}
		if m-3 >= i && ((s[m-3] == 0xef && s[m-2] == 0xbb && s[m-1] == 0xbf) ||
			(s[m-3] == 0xe2 && s[m-2] == 0x80 && s[m-1] >= 0x8b && s[m-1] <= 0x8f)) {
			padded = true
			m -= 3
			continue
		}
		break
	}
	h := offset64
	n := 0
	emit := func(b byte) {
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if b == 0 || b <= 0x1f {
			padded = true
			return
		}
		h ^= uint64(b)
		h *= prime64
		n++
	}
	for i < m {
		c := s[i]
		if c == '\\' && i+1 < m {
			escaped = true
			nxt := s[i+1]
			if (nxt == 'u' || nxt == 'U') && i+5 < m && isHexChar(s[i+2]) && isHexChar(s[i+3]) && isHexChar(s[i+4]) && isHexChar(s[i+5]) {
				cp := (uint16(decodeHexNibble(s[i+2])) << 12) | (uint16(decodeHexNibble(s[i+3])) << 8) |
					(uint16(decodeHexNibble(s[i+4])) << 4) | uint16(decodeHexNibble(s[i+5]))
				if cp == 0 || cp == 0xfeff || (cp >= 0x200b && cp <= 0x200f) {
					padded = true
				} else if cp < 0x80 {
					emit(byte(cp))
				} else {
					emit(byte(cp >> 8))
					emit(byte(cp))
				}
				i += 6
				continue
			}
			emit(nxt)
			i += 2
			continue
		}
		emit(c)
		i++
	}
	if escaped {
		flags |= jsonKeyFlagEscaped
	}
	if padded {
		flags |= jsonKeyFlagPadded
	}
	if n > 65535 {
		n = 65535
	}
	return h, uint16(n), flags
}

func classifySensitiveJSONKey(s string) uint16 {
	var buf [32]byte
	n := 0
	i, m := 0, len(s)
	for i < m {
		c := s[i]
		if c <= 0x20 || c == 0x7f {
			i++
			continue
		}
		if i+2 < m && ((c == 0xef && s[i+1] == 0xbb && s[i+2] == 0xbf) ||
			(c == 0xe2 && s[i+1] == 0x80 && s[i+2] >= 0x8b && s[i+2] <= 0x8f)) {
			i += 3
			continue
		}
		break
	}
	for m > i {
		c := s[m-1]
		if c <= 0x20 || c == 0x7f {
			m--
			continue
		}
		if m-3 >= i && ((s[m-3] == 0xef && s[m-2] == 0xbb && s[m-1] == 0xbf) ||
			(s[m-3] == 0xe2 && s[m-2] == 0x80 && s[m-1] >= 0x8b && s[m-1] <= 0x8f)) {
			m -= 3
			continue
		}
		break
	}
	emit := func(b byte) {
		if b == 0 || b <= 0x1f {
			return
		}
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if n < len(buf) {
			buf[n] = b
		}
		n++
	}
	for i < m {
		c := s[i]
		if c == '\\' && i+1 < m {
			nxt := s[i+1]
			if (nxt == 'u' || nxt == 'U') && i+5 < m && isHexChar(s[i+2]) && isHexChar(s[i+3]) && isHexChar(s[i+4]) && isHexChar(s[i+5]) {
				cp := (uint16(decodeHexNibble(s[i+2])) << 12) | (uint16(decodeHexNibble(s[i+3])) << 8) |
					(uint16(decodeHexNibble(s[i+4])) << 4) | uint16(decodeHexNibble(s[i+5]))
				if cp >= 0x20 && cp < 0x80 {
					emit(byte(cp))
				}
				i += 6
				continue
			}
			emit(nxt)
			i += 2
			continue
		}
		emit(c)
		i++
	}
	if n == 0 || n > len(buf) {
		return 0
	}
	switch string(buf[:n]) {
	case "role", "admin", "isadmin", "is_admin", "permission", "permissions", "privilege", "privileges",
		"scope", "sub", "alg", "typ", "exp", "aud", "iss", "auth", "verified", "group", "groups", "tier", "level", "bypass":
		return jsonKeyFlagSensitive | jsonKeyFlagAuth
	case "cmd", "command", "exec", "user", "username", "email", "account", "amount", "price",
		"status", "action", "token", "id", "uid", "userid", "user_id", "__proto__", "constructor", "prototype", "@type",
		"url", "redirect", "next", "target", "host", "password", "passwd", "secret", "key",
		"balance", "credit", "discount", "total", "qty", "quantity", "owner", "plan",
		"active", "enabled", "allow", "deny", "debug", "eval", "query", "filter", "where", "table", "file", "path":
		return jsonKeyFlagSensitive
	}
	return 0
}

func classifyMongoOperatorJSONKey(s string, nested bool) uint8 {
	var buf [20]byte
	n := 0
	for i := 0; i < len(s); {
		c := s[i]
		if c == '\\' && i+5 < len(s) && (s[i+1] == 'u' || s[i+1] == 'U') &&
			isHexChar(s[i+2]) && isHexChar(s[i+3]) && isHexChar(s[i+4]) && isHexChar(s[i+5]) {
			cp := (uint16(decodeHexNibble(s[i+2])) << 12) | (uint16(decodeHexNibble(s[i+3])) << 8) |
				(uint16(decodeHexNibble(s[i+4])) << 4) | uint16(decodeHexNibble(s[i+5]))
			if cp < 0x20 || cp >= 0x80 {
				return 0
			}
			c = byte(cp)
			i += 6
		} else {
			i++
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if n >= len(buf) {
			return 0
		}
		buf[n] = c
		n++
	}
	if n < 3 || buf[0] != '$' {
		return 0
	}
	switch string(buf[:n]) {
	case "$where", "$expr", "$function", "$accumulator":
		return 4
	case "$ne":
		if nested {
			return 1
		}
	case "$gt", "$gte", "$lt", "$lte", "$nin":
		if nested {
			return 2
		}
	case "$regex":
		if nested {
			return 3
		}
	}
	return 0
}

func isNonRFCJSONLiteral(s string) bool {
	if len(s) == 0 {
		return false
	}
	if s == "true" || s == "false" || s == "null" {
		return false
	}
	// Check strict RFC 8259 JSON number: -?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?
	i, n := 0, len(s)
	if s[i] == '-' {
		i++
		if i >= n {
			return true
		}
	}
	if s[i] == '0' {
		i++
		if i < n && s[i] >= '0' && s[i] <= '9' {
			// Leading zero (octal/parser differential like 01, 00)
			return true
		}
		if i < n && (s[i] == 'x' || s[i] == 'X') {
			// Hex literal like 0x10
			return true
		}
	} else if s[i] >= '1' && s[i] <= '9' {
		for i < n && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	} else {
		// NaN, Infinity, +1, .5, undefined, True, False, None, etc.
		return true
	}
	if i < n && s[i] == '.' {
		i++
		if i >= n || s[i] < '0' || s[i] > '9' {
			return true
		}
		for i < n && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	}
	if i < n && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i < n && (s[i] == '+' || s[i] == '-') {
			i++
		}
		if i >= n || s[i] < '0' || s[i] > '9' {
			return true
		}
		for i < n && s[i] >= '0' && s[i] <= '9' {
			i++
		}
	}
	return i != n
}

func (p *httpProtocolFacts) observeJSONField(part ragel.FlowPart, parent int, scopeID int32, scopeTag uint8, text string, slots *[64]jsonKeySlot) {
	p.jsonSeen = true
	switch part {
	case plans.FlowJSONName:
		p.jsonPendingCL = false
		p.jsonPendingTE = false
		p.jsonPendingNoSQLOp = 0
		p.jsonCurIdx = -1
		p.jsonDupIdx = -1
		if scopeTag == plans.JSONObjectScope {
			if !p.jsonRootScopeSet {
				p.jsonRootScope = scopeID
				p.jsonRootScopeSet = true
			}
			if len(text) >= 3 && len(text) <= 48 && (text[0] == '$' || text[0] == '\\') {
				switch classifyMongoOperatorJSONKey(text, scopeID != p.jsonRootScope) {
				case 4:
					p.jsonNoSQLOp = true
				case 1, 2, 3:
					p.jsonPendingNoSQLOp = classifyMongoOperatorJSONKey(text, scopeID != p.jsonRootScope)
					p.jsonPendingNoSQLScope = scopeID
				}
			}
		}
		if scopeTag == plans.JSONObjectScope && slots != nil && len(text) > 0 && len(text) <= 256 {
			h, nlen, kflags := normalizeJSONKey(text)
			found := -1
			for i := 0; i < p.jsonKeyCount; i++ {
				if slots[i].scopeID == scopeID && slots[i].normHash == h && slots[i].normLen == nlen {
					found = i
					break
				}
			}
			if found >= 0 {
				p.jsonDupIdx = found
				p.jsonDupScope = scopeID
				p.jsonDupFlags = kflags | slots[found].flags | classifySensitiveJSONKey(text)
				if p.jsonDupFlags&(jsonKeyFlagEscaped|jsonKeyFlagPadded) != 0 {
					p.jsonParserDiff = true
					if p.jsonDupFlags&jsonKeyFlagAuth != 0 {
						p.jsonAuthTamper = true
					}
				}
			} else if p.jsonKeyCount < len(slots) {
				idx := p.jsonKeyCount
				p.jsonKeyCount++
				slots[idx] = jsonKeySlot{
					scopeID:  scopeID,
					normHash: h,
					normLen:  nlen,
					flags:    kflags,
				}
				p.jsonCurIdx = idx
				p.jsonCurScope = scopeID
			}
		}
		if len(text) == 4 && eqFoldTrimJSONKey(text, "body") {
			p.jsonSawBody = true
		} else if len(text) == 7 && eqFoldTrimJSONKey(text, "headers") {
			p.jsonSawHeaders = true
			p.jsonHeadersParent = parent
			p.jsonTupleExpectCL = false
			p.jsonTupleExpectTE = false
		} else if len(text) >= 14 && len(text) <= 20 {
			if eqFoldTrimJSONKey(text, "content-length") {
				p.jsonPendingCL = true
				p.jsonPendingCLPar = parent
			} else if eqFoldTrimJSONKey(text, "transfer-encoding") {
				p.jsonPendingTE = true
				p.jsonPendingTEPar = parent
			}
		}
	case plans.FlowJSONString, plans.FlowJSONLiteral:
		if p.jsonPendingNoSQLOp != 0 {
			if scopeID == p.jsonPendingNoSQLScope {
				switch p.jsonPendingNoSQLOp {
				case 1: // $ne
					if len(text) == 0 || text == "null" || text == "true" || text == "false" ||
						text == "0" || text == "1" || text == "-1" || (part == plans.FlowJSONString && len(text) <= 4 && eqFoldTrimJSONKey(text, "none")) {
						p.jsonNoSQLOp = true
					}
				case 2: // $gt/$gte/$lt/$lte/$nin
					if len(text) == 0 || text == "null" {
						p.jsonNoSQLOp = true
					}
				case 3: // $regex
					if text == ".*" || text == ".+" || (len(text) >= 1 && text[0] == '^') {
						p.jsonNoSQLOp = true
					}
				}
			}
			p.jsonPendingNoSQLOp = 0
		}
		if part == plans.FlowJSONLiteral && scopeTag != 0 && isNonRFCJSONLiteral(text) {
			p.jsonParserDiff = true
		}
		if slots != nil {
			if p.jsonCurIdx >= 0 && scopeID == p.jsonCurScope {
				slots[p.jsonCurIdx].valHash = fnv1aString(text)
				slots[p.jsonCurIdx].valLen = int32(len(text))
				slots[p.jsonCurIdx].flags |= jsonKeyFlagHasVal
				p.jsonCurIdx = -1
			} else if p.jsonDupIdx >= 0 && scopeID == p.jsonDupScope {
				sl := &slots[p.jsonDupIdx]
				vh := fnv1aString(text)
				diffVal := sl.flags&jsonKeyFlagHasVal == 0 || vh != sl.valHash || int32(len(text)) != sl.valLen
				if diffVal && (p.jsonDupFlags&(jsonKeyFlagSensitive|jsonKeyFlagEscaped|jsonKeyFlagPadded) != 0 || p.jsonKeyCount <= 8) {
					p.jsonParserDiff = true
					if p.jsonDupFlags&jsonKeyFlagAuth != 0 {
						p.jsonAuthTamper = true
					}
				}
				p.jsonDupIdx = -1
			}
		}
		if p.jsonPendingCL && parent == p.jsonPendingCLPar {
			p.jsonPendingCL = false
			p.recordJSONCL(text)
		} else if p.jsonPendingTE && parent == p.jsonPendingTEPar {
			p.jsonPendingTE = false
			p.jsonHaveTE = true
			if p.jsonHaveCL {
				p.jsonSmuggle = true
			}
		} else if p.jsonSawHeaders && parent == p.jsonHeadersParent {
			if p.jsonTupleExpectCL {
				p.jsonTupleExpectCL = false
				p.recordJSONCL(text)
			} else if p.jsonTupleExpectTE {
				p.jsonTupleExpectTE = false
				p.jsonHaveTE = true
				if p.jsonHaveCL {
					p.jsonSmuggle = true
				}
			} else if part == plans.FlowJSONString && len(text) >= 14 && len(text) <= 20 {
				if eqFoldTrimJSONKey(text, "content-length") {
					p.jsonTupleExpectCL = true
				} else if eqFoldTrimJSONKey(text, "transfer-encoding") {
					p.jsonTupleExpectTE = true
				}
			}
		}
	case plans.FlowOpaque:
		if p.jsonSeen && len(text) >= 2 {
			if (text[0] == '/' && (text[1] == '*' || text[1] == '/')) || text[0] == '\'' {
				p.jsonParserDiff = true
			}
		}
	}
}

func (r *FieldResult) liveFacts() *ragel.FieldFacts {
	if r.factsRef != nil {
		return r.factsRef
	}
	return &r.Facts
}

func (p *httpProtocolFacts) observeHeaderName(propRole ragel.Role, propClass ragel.Class, nameLen int) {
	p.request.headers++
	if propRole == 0 {
		return
	}
	switch propRole {
	case plans.HeaderContentLength:
		p.clCount++
		if nameLen != len("content-length") {
			p.smuggling |= HTTPSmuggleTEObfuscated
		}
		if p.clCount > 1 {
			p.smuggling |= HTTPSmuggleCLConflict
			p.framingConflict = true
		}
		if p.teCount > 0 {
			p.smuggling |= HTTPSmuggleCLTEDesync
			p.framingConflict = true
		}
	case plans.HeaderTransferEncoding:
		p.teCount++
		if nameLen != len("transfer-encoding") {
			p.smuggling |= HTTPSmuggleTEObfuscated
		}
		if p.teCount > 1 {
			p.smuggling |= HTTPSmuggleTEObfuscated
			p.framingConflict = true
		}
		if p.clCount > 0 {
			p.smuggling |= HTTPSmuggleCLTEDesync
			p.framingConflict = true
		}
	case plans.HeaderContentType:
		p.sawContentType = true
	case plans.HeaderAuth:
		p.request.authorization = true
		p.authCount++
	case plans.HeaderProxyAuth, plans.HeaderForwardedAuth:
		p.request.authorization = true
		p.proxyAuthCount++
	case plans.HeaderAPIKey, plans.HeaderToken:
		p.request.authorization = true
	case plans.HeaderCookie:
		p.request.cookie = true
	case plans.HeaderAcceptLanguage:
		p.request.language = true
	case plans.HeaderFetchMode, plans.HeaderBrowser:
		p.request.fetch = true
	case plans.HeaderSignature:
		p.request.signature = true
	case plans.HeaderRPC, plans.HeaderConnect:
		p.request.rpcMedia = true
	case plans.HeaderUserAgent:
		p.request.agent.present = true
	case plans.HeaderRoute:
		p.routeOverrideCount++
		p.trust |= HTTPTrustRouteOverride
		p.request.anomaly = max(p.request.anomaly, 0.75)
	case plans.HeaderFramingAlias:
		p.smuggling |= HTTPSmuggleTEObfuscated
		p.request.anomaly = max(p.request.anomaly, 0.85)
	case plans.HeaderAdmin, plans.HeaderPrincipal:
		p.request.path.admin = true
		p.request.anomaly = max(p.request.anomaly, 0.65)
	case plans.HeaderResponseOnly, plans.HeaderIPAlias:
		p.request.anomaly = max(p.request.anomaly, 0.70)
	case plans.HeaderTrust:
		kind := plans.TrustHeaderKind(propClass & plans.HeaderTrustKindMask)
		switch kind {
		case plans.TrustHeaderRouteOverride:
			p.routeOverrideCount++
			p.trust |= HTTPTrustRouteOverride
			p.request.anomaly = max(p.request.anomaly, 0.75)
		case plans.TrustHeaderForwardedHost:
			p.trust |= HTTPTrustHostAuthorityConflict
			p.request.anomaly = max(p.request.anomaly, 0.65)
		case plans.TrustHeaderMethodOverride:
			p.request.anomaly = max(p.request.anomaly, 0.55)
		case plans.TrustHeaderIPChain, plans.TrustHeaderSingleIP, plans.TrustHeaderBypassIP, plans.TrustHeaderForwarded7239:
			p.ipTrustCount++
			if p.ipTrustCount > 1 {
				p.trust |= HTTPTrustMultiHeaderConflict
			}
			p.request.anomaly = max(p.request.anomaly, 0.45)
		}
	}
}

func (p *httpProtocolFacts) observeRequest(res *FieldResult, vec *PVec2x, hasVec bool, text string) {
	id := res.Identity
	lf := res.liveFacts()
	prop := id.Property
	switch id.Part {
	case plans.FlowMethod:
		p.request.method = exactMethodClass(res.Exact)
		p.method = exactMethodName(res.Exact)
		if p.method != "" {
			p.observeMethodWire(p.method)
		} else {
			p.observeMethodWire(text)
		}
	case plans.FlowTarget:
		p.observeTargetWire(text)
		n := lf.RawEnd - lf.RawStart
		if res.liveStats != nil && res.liveStats.Slashes > 0 {
			p.request.depth = min(8, res.liveStats.Slashes)
		} else if n > 0 {
			p.request.depth = 1
		}
		if hasVec && vec != nil {
			if vec[DimReconScannerSignal] >= 0.35 || vec[DimPrimPathTraversal] >= 0.35 {
				p.request.path.debugProbe = true
			}
			if vec[Dim2xSubAuthJWTTamper] >= 0.35 {
				p.request.path.authLogin = true
			}
			if vec[DimPrimWebShellCode] >= 0.35 {
				p.request.dynamicPath = true
			}
		}
	case plans.FlowHeaderName:
		p.observeHeaderName(prop.Role, prop.Class, lf.RawEnd-lf.RawStart)
	case plans.FlowHeaderValue:
		p.observeHeaderValue(prop.Role, prop.Class, text)
		markHit := plans.HeaderAnomalyMarkHit(prop.Role, prop.ValueMask, lf.Raw.Mask)
		if markHit {
			p.request.anomaly = max(p.request.anomaly, 0.55)
		}
		if hasVec && vec != nil {
			risk := maxParamSlotAttack(vec)
			switch prop.Role {
			case plans.HeaderUserAgent:
				p.request.agent.present = true
				pl, _ := httpPayloadActions()
				hasUA := pl != nil && res.liveAct.Available(ragel.TrackRaw)
				switch {
				case (hasUA && res.liveAct.Flag(ragel.TrackRaw, pl.flags.uaScannerTool)) || vec[DimReconScannerSignal] >= 0.35 || risk >= 0.45:
					p.request.agent.scannerTool = true
				case hasUA && res.liveAct.Flag(ragel.TrackRaw, pl.flags.uaAICLIAgent):
					p.request.agent.aiOrCLIAgent = true
				case hasUA && res.liveAct.Flag(ragel.TrackRaw, pl.flags.uaSDKClient):
					p.request.agent.sdkClient = true
				case hasUA && res.liveAct.Flag(ragel.TrackRaw, pl.flags.uaMozilla5) && res.liveAct.Flag(ragel.TrackRaw, pl.flags.uaBrowserEngine):
					p.request.agent.mozilla5 = true
					p.request.agent.browserEngine = true
				}
			case plans.HeaderTrust, plans.HeaderRoute:
				if risk >= 0.35 || markHit {
					p.trust |= HTTPTrustSyntaxInjection
					p.request.anomaly = max(p.request.anomaly, 0.85)
				}
			case plans.HeaderHost:
				if markHit || vec[Dim2xSubURLAuthorityRisk] >= 0.90 ||
					vec[Dim2xSubCRLFHeaderSplit] >= 0.35 || vec[DimPrimSQLDML] >= 0.35 ||
					vec[DimPrimXSSTagDOM] >= 0.35 || vec[DimPrimCmdShellMeta] >= 0.35 ||
					vec[DimPrimTemplateExpr] >= 0.35 || vec[Dim2xSubJNDILookup] >= 0.35 ||
					vec[DimPrimPathTraversal] >= 0.35 || vec[DimPrimWebShellCode] >= 0.35 {
					p.trust |= HTTPTrustSyntaxInjection
					p.request.anomaly = max(p.request.anomaly, 0.85)
				}
			}
		}
	case plans.FlowCookieValue, plans.FlowCookieName:
		if res.HasItem && (id.Part == plans.FlowCookieValue || id.Bare) {
			if id.Bare {
				p.cookieFragments++
			} else {
				if res.Item.Duplicate {
					p.cookieDuplicates++
				}
				if res.Item.DuplicateUnknown {
					p.cookieNamesIncomplete = true
				}
				if res.Item.BadName || res.Item.Unbalanced {
					p.cookieAnomalies++
				}
			}
		}
	case plans.FlowFormName, plans.FlowFormValue, plans.FlowBody, plans.FlowOpaque:
		// Micro-chunked WAF split / chunk-extension evasion: a discontinuous
		// chunked entity field whose wire span carries >33% chunk-framing overhead.
		if p.teCount > 0 && id.Discontinuous && lf.Raw.Bytes > 0 {
			wireSpan := lf.RawEnd - lf.RawStart
			if wireSpan > lf.Raw.Bytes+max(16, lf.Raw.Bytes/3) {
				p.request.anomaly = max(p.request.anomaly, 0.78)
			}
		}
		// Unframed / boundary-mismatched multipart entity: Content-Type declared
		// multipart so the framing grammar entered unframed-multipart and emitted
		// a FlowOpaque body starting with '--' while zero parts matched,
		// alongside header-boundary CRLF splitting inside the opaque entity.
		if id.Part == plans.FlowOpaque && lf.Raw.Bytes > 0 && res.liveStats != nil && res.liveStats.RawTrim.FirstByte == '-' {
			p.opaqueDash = true
			if !p.request.upload && p.clCount == 0 && p.teCount == 0 &&
				hasVec && vec != nil && vec[Dim2xSubCRLFHeaderSplit] >= 0.50 {
				p.smuggling |= HTTPSmuggleTEObfuscated
			}
		}
	case plans.FlowPartHeader, plans.FlowPartData:
		p.request.upload = true
		p.request.bodyUpload = true
		pl, _ := httpPayloadActions()
		hasAct := pl != nil && res.liveAct.Available(ragel.TrackRaw)
		if id.Part == plans.FlowPartHeader {
			if hasAct {
				fl := &pl.flags
				if res.liveAct.Flag(ragel.TrackRaw, fl.partFnPrimaryScript) {
					p.curPartFnScript = true
				}
				if res.liveAct.Flag(ragel.TrackRaw, fl.partFnSafeExt) {
					p.curPartFnSafe = true
				}
			}
			if lf.Raw.Classes&plans.PartHeaderDisguise != 0 {
				p.curPartCTDisguise = true
			}
			if lf.Raw.Classes&plans.PartHeaderExec != 0 {
				p.curPartCTExec = true
			}
			if (p.curPartFnScript && (p.curPartCTDisguise || p.curPartCTExec)) ||
				(p.curPartFnSafe && p.curPartCTExec) {
				p.uploadBehavior = true
			}
		} else {
			execBody := lf.Raw.Classes&plans.PartBodyExecMagic != 0
			if !execBody && hasAct {
				fl := &pl.flags
				execBody = res.liveAct.Flag(ragel.TrackRaw, fl.phpOpenTag) ||
					res.liveAct.Flag(ragel.TrackRaw, fl.erbOpenTag) ||
					res.liveAct.Flag(ragel.TrackRaw, fl.hardXSS) ||
					res.liveAct.Chain(ragel.TrackRaw, pl.ids.webshellPHP).Unfenced > 0
			}
			if execBody && (p.curPartFnScript || p.curPartFnSafe || p.curPartCTDisguise || p.curPartCTExec) {
				p.uploadBehavior = true
			}
			p.curPartFnScript = false
			p.curPartFnSafe = false
			p.curPartCTDisguise = false
			p.curPartCTExec = false
		}
	case plans.FlowJSONName, plans.FlowJSONString, plans.FlowJSONLiteral:
		if hasVec && vec != nil && vec[DimStructuredLike] >= 0.65 {
			p.request.bodyRPC = p.request.bodyRPC || p.request.rpcMedia
		}
	}
}

func (p *httpProtocolFacts) observeResponse(res *FieldResult, vec *PVec2x, hasVec bool) {
	id := res.Identity
	prop := id.Property
	switch id.Part {
	case plans.FlowStatusCode:
		p.response.status = plans.StatusValue(res.Exact)
	case plans.FlowHeaderName, plans.FlowHeaderValue:
		switch prop.Role {
		case plans.HeaderChallenge:
			p.response.auth = responseChallenge
		case plans.HeaderLocation:
			p.response.auth = responseRedirect
		case plans.HeaderDisposition:
			p.response.export = true
			p.response.body.dump = true
		}
	case plans.FlowBody, plans.FlowOpaque:
		lf := res.liveFacts()
		n := lf.RawEnd - lf.RawStart
		p.response.length += n
		if n > 0 {
			p.response.body.present = true
		}
		if hasVec && vec != nil {
			if vec[DimStructuredLike] >= 0.55 {
				p.response.body.json = true
			}
			if vec[DimPrimXSSTagDOM] >= 0.40 {
				p.response.body.html = true
			}
			if vec[Dim2xSubSQLiTimeError] >= 0.45 || vec[DimPrimSQLDML] >= 0.55 {
				p.response.body.hits[0]++
			}
			if vec[Dim2xSubAuthJWTTamper] >= 0.50 || vec[DimPrimPathTraversal] >= 0.55 {
				p.response.body.hits[1]++
			}
			if vec[DimReconScannerSignal] >= 0.55 {
				p.response.body.hits[2]++
			}
			if vec[Dim2xSubCMDiUnix] >= 0.50 || vec[DimPrimCmdShellMeta] >= 0.60 {
				p.response.body.hits[3]++
			}
			if p.response.export || n >= 65536 {
				p.response.body.dump = true
			}
		}
	}
}

func droppedTransportHeaderRoles() []ragel.Role {
	return []ragel.Role{
		plans.HeaderContentLength, plans.HeaderContentEncoding,
		plans.HeaderContentType, plans.HeaderConnection, plans.HeaderAccept,
		plans.HeaderAcceptLanguage, plans.HeaderFetchMode, plans.HeaderBrowser,
		plans.HeaderParameter, plans.HeaderTE, plans.HeaderUpgrade,
		plans.HeaderWebSocketKey, plans.HeaderWebSocketVersion, plans.HeaderHTTP2Settings,
	}
}

func isDroppedTransportHeaderRole(role ragel.Role) bool {
	switch role {
	case plans.HeaderContentLength, plans.HeaderTransferEncoding, plans.HeaderContentEncoding,
		plans.HeaderContentType, plans.HeaderConnection, plans.HeaderAccept,
		plans.HeaderAcceptLanguage, plans.HeaderFetchMode, plans.HeaderBrowser,
		plans.HeaderParameter, plans.HeaderTE, plans.HeaderUpgrade,
		plans.HeaderWebSocketKey, plans.HeaderWebSocketVersion, plans.HeaderHTTP2Settings:
		return true
	default:
		return false
	}
}

// shouldAdmitHeaderValue selects security-relevant or attack-carrying HTTP
// header values for field ranking while avoiding benign transport framing
// headers (Content-Length, Connection, Accept-Encoding, etc.) when clean.
func shouldAdmitHeaderValue(prop ragel.PropertyIdentity, state FieldState, v *PVec2x) bool {
	if v != nil && maxParamSlotAttack(v) >= 0.15 {
		return true
	}
	if state == FieldConstant {
		return false
	}
	return !isDroppedTransportHeaderRole(prop.Role)
}

// isPureBinaryMediaPart reports whether a multipart FlowPartData payload starts
// with a verified binary media magic signature (PNG/JPEG/GIF/PDF/ZIP/RIFF/GZIP)
// and carries zero executable, polyglot, or injection attack signals from the
// single-pass StreamProgram.
func isPureBinaryMediaPart(res *FieldResult, v *PVec2x) bool {
	if res == nil || res.Identity.Part != plans.FlowPartData {
		return false
	}
	lf := res.liveFacts()
	if lf.Raw.Classes&plans.PartBodyMediaMagic == 0 || lf.Raw.Classes&plans.PartBodyExecMagic != 0 {
		return false
	}
	if res.liveAct.Available(ragel.TrackRaw) {
		pl, _ := httpPayloadActions()
		if pl != nil {
			fl := &pl.flags
			act := &res.liveAct
			if act.Flag(ragel.TrackRaw, fl.phpOpenTag) ||
				act.Flag(ragel.TrackRaw, fl.erbOpenTag) ||
				act.Flag(ragel.TrackRaw, fl.hardXSS) ||
				act.Flag(ragel.TrackRaw, fl.scalarProofHit) ||
				act.Flag(ragel.TrackRaw, fl.xxeActive) ||
				act.Flag(ragel.TrackRaw, fl.hardXXE) ||
				act.Flag(ragel.TrackRaw, fl.hardCmdUnix) ||
				act.Flag(ragel.TrackRaw, fl.hardCmdWin) ||
				act.Flag(ragel.TrackRaw, fl.hardSQLCore) ||
				act.Flag(ragel.TrackRaw, fl.sstiDoubleBraceGadget) ||
				act.Flag(ragel.TrackRaw, fl.sensFileAnyHit) ||
				act.Flag(ragel.TrackRaw, fl.highRiskFile) ||
				act.Flag(ragel.TrackRaw, fl.maskedSystemPath) {
				return false
			}
			id := &pl.ids
			if act.Chain(ragel.TrackRaw, id.webshellPHP).Hits != 0 ||
				act.Chain(ragel.TrackRaw, id.webshellExecIn).Hits != 0 ||
				act.Chain(ragel.TrackRaw, id.webshellExecBare).Hits != 0 ||
				act.Chain(ragel.TrackRaw, id.xssScriptOpen).Hits != 0 ||
				act.Chain(ragel.TrackRaw, id.xssEventAttr).Hits != 0 ||
				act.Chain(ragel.TrackRaw, id.cmdShellExec).Hits != 0 ||
				act.Chain(ragel.TrackRaw, id.cmdSubshell).Hits != 0 ||
				act.Chain(ragel.TrackRaw, id.xxeEntitySys).Hits != 0 ||
				act.Chain(ragel.TrackRaw, id.sqlUnionCore).Hits != 0 ||
				act.Chain(ragel.TrackRaw, id.jndiLookup).Hits != 0 ||
				act.Chain(ragel.TrackRaw, id.pathSensitiveFile).Hits != 0 {
				return false
			}
		}
	}
	if v != nil {
		if v[DimPrimWebShellCode] >= 0.25 || v[DimPrimXSSTagDOM] >= 0.25 ||
			v[DimPrimXSSEventProto] >= 0.25 || v[DimPrimSQLDML] >= 0.25 ||
			v[DimPrimSQLFunc] >= 0.25 || v[DimPrimCmdShellMeta] >= 0.25 ||
			v[DimPrimCmdBinOS] >= 0.25 || v[DimPrimPathTraversal] >= 0.25 ||
			v[DimPrimXXEEntity] >= 0.25 || v[DimPrimTemplateExpr] >= 0.25 ||
			v[DimPrimSSRFNetScheme] >= 0.25 || v[DimPrimDeserMagic] >= 0.25 {
			return false
		}
	}
	return true
}
