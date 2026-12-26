package secvec

import "github.com/yaklang/minirehs/ragel"

import "unicode/utf8"

// A destination is a whole scalar, never a substring in a document,
// authority-like field name, or sequence of fragments from multiple tracks.
type destinationUse uint8

const (
	incidentalDestination destinationUse = iota
	fetchDestination
	navigationDestination
)

func destinationProof(b []byte, use destinationUse, origin []byte) scalarProof {
	if len(b) < 6 || len(b) > maxProofBytes {
		return scalarProof{}
	}
	if internalEndpoint(b, use) {
		return scalarProof{ClassSSRF, "internal_endpoint"}
	}
	if edge := navigationEdge(b, use, origin); edge != "" {
		if edge == "delegated_service" {
			return scalarProof{ClassSSRF, edge}
		}
		return scalarProof{ClassOpenRedirect, edge}
	}
	return scalarProof{}
}

func schemeRelativeLoopbackEndpoint(b []byte) bool {
	if !operandStarts(b, "//") && !operandStarts(b, "\\@") && !operandStarts(b, "/\\@") && !operandStarts(b, "\\\\@") {
		return false
	}
	if operandStarts(b, "///") {
		return false
	}
	i := 0
	for i < len(b) && (b[i] == '/' || b[i] == '\\' || b[i] == '@') {
		i++
	}
	rest := b[i:]
	if len(rest) < 3 {
		return false
	}
	end := len(rest)
	for j, c := range rest {
		if c <= ' ' || c == 127 || c == '<' || c == '>' || c == '"' || c == '\'' || c == 0x60 || c == '\\' {
			return false
		}
		if end == len(rest) && (c == '/' || c == '?' || c == '#') {
			end = j
		}
	}
	if end == 0 || end > 128 {
		return false
	}
	auth := rest[:end]
	if at := findLastByte(auth, '@'); at >= 0 {
		auth = auth[at+1:]
	}
	if len(auth) == 0 || !mayBeTrustIPAuthority(auth) {
		return false
	}
	addr := parseTrustIPToken(auth, false, false)
	return addr.valid && (addr.scope == ipScopeLoopback || addr.scope == ipScopeMetadata)
}

func sensitiveLocalFileURI(path []byte) bool {
	for _, c := range path {
		if c <= ' ' || c == 127 || c == '<' || c == '>' || c == '"' || c == '\'' {
			return false
		}
	}
	for _, p := range [...]string{
		"/etc/passwd", "/etc/shadow", "/etc/hosts", "/etc/group", "/etc/crontab",
		"/proc/self/", "/proc/1/", "/var/run/docker.sock", "/run/docker.sock",
		"/var/run/secrets/kubernetes.io/", "/android_asset/",
		"/c:/windows/", "/windows/win.ini", "/windows/system32/",
	} {
		if sliceHasPrefixASCII(path, p) {
			return true
		}
	}
	return false
}

func dictCommandVerbPath(path []byte) bool {
	for _, v := range [...]string{"/get ", "/post ", "/put ", "/delete ", "/head ", "/info ", "/stats ", "/config ", "/auth ", "/set ", "/eval "} {
		if sliceHasPrefixASCII(path, v) {
			return true
		}
	}
	return false
}

func multiAtInternalAuthority(auth []byte) bool {
	firstAt := findByte(auth, '@')
	if firstAt < 0 {
		return false
	}
	rem := auth
	for len(rem) > 0 {
		seg, tail, hasAt := takeOperand(rem, '@')
		if !hasAt {
			break
		}
		rem = tail
		if len(seg) > 0 && mayBeTrustIPAuthority(seg) {
			p := parseTrustIPToken(seg, false, false)
			if p.valid && (p.scope == ipScopeLoopback || p.scope == ipScopePrivate || p.scope == ipScopeMetadata) {
				return true
			}
		}
	}
	return false
}

func hasHexIPv4Authority(auth []byte) bool {
	host, _, _ := takeOperand(auth, ':')
	if sliceHasPrefixASCII(host, "0x") && len(host) >= 4 {
		return true
	}
	rem := host
	for len(rem) > 0 {
		seg, tail, more := takeOperand(rem, '.')
		if sliceHasPrefixASCII(seg, "0x") && len(seg) >= 3 {
			return true
		}
		if !more {
			break
		}
		rem = tail
	}
	return false
}

func internalEndpoint(b []byte, use destinationUse) bool {
	if len(b) > 0 && !isASCIIAlphaByte(b[0]) {
		return schemeRelativeLoopbackEndpoint(b)
	}
	scheme, _, ok := takeOperand(b[:min(len(b), 17)], ':')
	if !ok || len(scheme) < 2 {
		return schemeRelativeLoopbackEndpoint(b)
	}
	rest := b[len(scheme)+1:]
	if !operandStarts(rest, "//") {
		return false
	}
	if eqFoldASCII(scheme, "unix") || eqFoldASCII(scheme, "http+unix") {
		return localSocketTarget(rest[2:])
	}
	if eqFoldASCII(scheme, "file") && operandStarts(rest, "///") {
		return sensitiveLocalFileURI(rest[2:])
	}
	web := eqFoldASCII(scheme, "http") || eqFoldASCII(scheme, "https")
	dictOrGopher := eqFoldASCII(scheme, "dict") || eqFoldASCII(scheme, "gopher")
	fileTransfer := eqFoldASCII(scheme, "ftp") || eqFoldASCII(scheme, "tftp") || eqFoldASCII(scheme, "smb") || eqFoldASCII(scheme, "sftp")
	if !web && !isAllowedSSRFScheme(scheme) && !fileTransfer && !eqFoldASCII(scheme, "redis") && !eqFoldASCII(scheme, "mysql") &&
		!eqFoldASCII(scheme, "postgresql") && !eqFoldASCII(scheme, "mongodb") {
		return false
	}
	rest = rest[2:]
	end := len(rest)
	sawSpaceInPath := false
	for i, c := range rest {
		if c == ' ' && dictOrGopher && end < len(rest) {
			sawSpaceInPath = true
			continue
		}
		if c <= ' ' || c == 127 || c == '<' || c == '>' || c == '"' || c == '\'' || c == 0x60 || c == '\\' {
			return false
		}
		if end == len(rest) && (c == '/' || c == '?' || c == '#') {
			end = i
		}
	}
	if end == 0 || end > 320 {
		return false
	}
	auth, path := rest[:end], rest[end:]
	if sawSpaceInPath && !dictCommandVerbPath(path) {
		return false
	}
	if multiAtInternalAuthority(auth) {
		return true
	}
	if i := findLastByte(auth, '@'); i >= 0 {
		auth = auth[i+1:]
	}
	if len(auth) == 0 {
		return false
	}
	if dictOrGopher {
		if _, port, hasPort := takeOperand(auth, ':'); hasPort && connectionPort(port) && infrastructurePort(port) && len(path) > 1 && path[0] == '/' {
			return true
		}
	}
	authCheck := auth
	var dotBuf [128]byte
	if len(auth) >= 8 && len(auth) <= len(dotBuf) && auth[0] >= '0' && auth[0] <= '9' {
		hostPart, portPart, hasPort := takeOperand(auth, ':')
		if len(hostPart) > 4 && hostPart[len(hostPart)-1] == '.' && hostPart[len(hostPart)-2] != '.' {
			n := copy(dotBuf[:], hostPart[:len(hostPart)-1])
			if hasPort {
				dotBuf[n] = ':'
				n++
				n += copy(dotBuf[n:], portPart)
			}
			authCheck = dotBuf[:n]
		}
	}
	if !mayBeTrustIPAuthority(authCheck) {
		return serviceAuthority(auth, path)
	}
	addr := parseTrustIPToken(authCheck, false, false)
	if !addr.valid {
		return serviceAuthority(auth, path)
	}
	if addr.scope == ipScopePublic || addr.scope == ipScopeUnknown {
		if addr.valid && addr.obfuscated && !addr.literalLoopback &&
			authCheck[0] < 0x80 && authCheck[0] != '[' && findByte(authCheck, '%') < 0 {
			return true
		}
		if fileTransfer && use == fetchDestination && addr.addr.IsValid() && len(path) > 1 && path[0] == '/' {
			return true
		}
		return false
	}
	if !web || addr.scope == ipScopeMetadata || addr.obfuscated && !addr.literalLoopback {
		return true
	}
	// RFC 6598 100.64.0.0/10 shared CGNAT / internal cloud mesh range, or explicit .localdomain alias.
	if addr.addr.Is4() {
		b4 := addr.addr.As4()
		if b4[0] == 100 && b4[1] >= 64 && b4[1] <= 127 {
			return true
		}
	}
	hostOnly, _, _ := takeOperand(auth, ':')
	if eqFoldASCII(hostOnly, "localhost.localdomain") || eqFoldASCII(hostOnly, "localhost.localdomain.") {
		return true
	}
	// A bare local address can be a development origin, health link or
	// telemetry. Require an independent service or request target role.
	if managementPath(path) || use == fetchDestination && (addr.addr.IsValid() || addr.literalLoopback) && len(path) > 0 && path[0] == '/' {
		return true
	}
	if i := findLastByte(auth, ':'); i >= 0 && findByte(auth[i+1:], ']') < 0 {
		port := auth[i+1:]
		if string(port) != "80" && string(port) != "443" && len(path) > 0 && path[0] == '/' {
			return infrastructurePort(port)
		}
	}
	return false
}

func localSocketTarget(path []byte) bool {
	if !operandStarts(path, "/run/") && !operandStarts(path, "/var/run/") {
		return false
	}
	for _, c := range path {
		if !sqlNameByte(c) && c != '-' && c != '.' && c != '/' && c != ':' {
			return false
		}
	}
	for len(path) > 0 {
		part, tail, _ := takeOperand(path, '/')
		if len(part) > 5 && (sliceHasSuffixASCII(part, ".sock") || sliceHasSuffixASCII(part, ".sock:")) {
			return true
		}
		path = tail
	}
	return false
}

func infrastructurePort(p []byte) bool {
	// Remote management, database, cache and orchestration services.
	switch string(p) {
	case "22", "23", "25", "53", "110", "139", "389", "445", "636", "1433", "1521", "2181",
		"2375", "2376", "2379", "2380", "3306", "5432", "5672", "5900", "6379", "6443", "8200", "8500",
		"9090", "9200", "9229", "9300", "10250", "10255", "11211", "15000", "27017":
		return true
	}
	return false
}

func managementPath(path []byte) bool {
	if len(path) < 2 || path[0] != '/' {
		return false
	}
	n := len(path)
	if i := findFirstAny3(path[1:], '/', '?', '#'); i >= 0 {
		n = 1 + i
	}
	switch string(path[1:n]) {
	case "admin", "internal", "private", "actuator", "debug", "metrics", "manager", "_cat", "_cluster", "_nodes", "_search",
		"config_dump", "server_info", "containers", "exec", "pods", "runningpods", "secrets", "version", "v2.0":
		return true
	}
	return false
}

// Only a bounded transformation of the complete value can prove an
// obscured endpoint. An escaped word in a sentence cannot contribute.
func concealedEndpoint(raw []byte) scalarProof {
	if len(raw) < 8 || len(raw) > maxProofBytes {
		return scalarProof{}
	}
	var dst [maxNumericView]byte
	var n int
	if raw[0] == '\\' {
		if raw[1] != 'u' && raw[1] != 'U' && raw[1] != 'x' && raw[1] != 'X' {
			return scalarProof{}
		}
		n = foldUnicodeHexEscapes(raw, dst[:])
		if n == len(raw) || n == len(dst) {
			return scalarProof{}
		}
	} else {
		n = foldScalarSyntax(raw, &dst, false)
	}
	if n > 0 {
		out := dst[:n]
		if internalEndpoint(out, fetchDestination) {
			return scalarProof{ClassSSRF, "obscured_endpoint"}
		}
		if n > 11 && sliceHasPrefixASCII(out, "javascript:") && !sliceHasPrefixASCII(raw, "javascript:") && browserActionCall(out[11:]) {
			return scalarProof{ClassXSS, "script_destination"}
		}
		if r, ok := readNavigationView(out, navigationDestination, true); ok {
			headLen := n - len(r.tail)
			if headLen > 0 && !equalRawPrefix(raw, out[:headLen]) {
				return scalarProof{ClassOpenRedirect, "scheme_boundary"}
			}
		}
	}
	return scalarProof{}
}

func equalRawPrefix(raw, prefix []byte) bool {
	if len(raw) < len(prefix) {
		return false
	}
	for i := 0; i < len(prefix); i++ {
		if raw[i] != prefix[i] {
			return false
		}
	}
	return true
}

func nulEncodedNavigation(raw []byte) bool {
	if len(raw) < 9 || len(raw) > 256 {
		return false
	}
	var step [256]byte
	src := raw
	if findByte(raw, '%') >= 0 {
		n := 0
		sawPct00 := false
		for i := 0; i < len(raw); i++ {
			if raw[i] == '%' && i+2 < len(raw) && isHexChar(raw[i+1]) && isHexChar(raw[i+2]) {
				v := (decodeHexNibble(raw[i+1]) << 4) | decodeHexNibble(raw[i+2])
				if v == 0 {
					sawPct00 = true
					i += 2
					continue
				}
				if v < 0x20 || v >= 0x7f {
					return false
				}
				step[n] = v
				n++
				i += 2
				continue
			}
			if raw[i] <= 0x20 || raw[i] >= 0x7f {
				return false
			}
			step[n] = raw[i]
			n++
		}
		if sawPct00 {
			_, ok := readNavigation(step[:n], navigationDestination)
			return ok
		}
		src = step[:n]
	}
	var clean [256]byte
	n := 0
	sawNul := false
	for i := 0; i < len(src); i++ {
		if src[i] == '%' && i+2 < len(src) && src[i+1] == '0' && src[i+2] == '0' {
			sawNul = true
			i += 2
			continue
		}
		if src[i] <= 0x20 || src[i] >= 0x7f {
			return false
		}
		clean[n] = src[i]
		n++
	}
	if !sawNul {
		return false
	}
	_, ok := readNavigation(clean[:n], navigationDestination)
	return ok
}

func hasPercentUEscape(b []byte) bool {
	for i := 0; i+5 < len(b); i++ {
		if b[i] == '%' && (b[i+1] == 'u' || b[i+1] == 'U') &&
			isHexChar(b[i+2]) && isHexChar(b[i+3]) && isHexChar(b[i+4]) && isHexChar(b[i+5]) {
			return true
		}
	}
	return false
}

func unicodePercentNavigation(b []byte) scalarProof {
	if len(b) < 10 || len(b) > 256 || !hasPercentUEscape(b) {
		return scalarProof{}
	}
	var out [512]byte
	n := 0
	changed := false
	for i := 0; i < len(b); i++ {
		if b[i] == '%' && i+5 < len(b) && (b[i+1] == 'u' || b[i+1] == 'U') &&
			isHexChar(b[i+2]) && isHexChar(b[i+3]) && isHexChar(b[i+4]) && isHexChar(b[i+5]) {
			cp := (rune(decodeHexNibble(b[i+2])) << 12) | (rune(decodeHexNibble(b[i+3])) << 8) |
				(rune(decodeHexNibble(b[i+4])) << 4) | rune(decodeHexNibble(b[i+5]))
			if cp <= 0x20 || cp >= 0xd800 || n+4 > len(out) {
				return scalarProof{}
			}
			n += utf8.EncodeRune(out[n:], cp)
			changed = true
			i += 5
			continue
		}
		if b[i] <= 0x20 || b[i] >= 0x7f || n+1 > len(out) {
			return scalarProof{}
		}
		out[n] = b[i]
		n++
	}
	if !changed {
		return scalarProof{}
	}
	if p := concealedEndpoint(out[:n]); p.family != "" {
		return p
	}
	if _, ok := readNavigation(out[:n], navigationDestination); ok {
		return scalarProof{ClassOpenRedirect, "scheme_boundary"}
	}
	return scalarProof{}
}

func hasEncodedLeadingSlashes(b []byte) bool {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\t' || sliceHasPrefixASCII(b, "%20")) {
		if b[0] == '%' {
			b = b[3:]
		} else {
			b = b[1:]
		}
	}
	for _, p := range [...]string{"%2f%2f", "%5c%5c", "/%5c", "%5c/", "%2f%5c", "%5c%2f", "%2f\\", "\\%2f", "%252f%252f", "%255c%255c"} {
		if sliceHasPrefixASCII(b, p) {
			return true
		}
	}
	return false
}

func hasSelectiveEncodedSlashAt(raw []byte) bool {
	if !sliceHasPrefixASCII(raw, "http://") && !sliceHasPrefixASCII(raw, "https://") && !operandStarts(raw, "//") {
		return false
	}
	for i := 0; i+3 < len(raw); i++ {
		if sliceHasPrefixASCII(raw[i:], "%2f@") || sliceHasPrefixASCII(raw[i:], "%2f%40") {
			return true
		}
	}
	return false
}

func obscuredPercentNavigation(raw []byte, urlCarrier bool, use destinationUse, origin []byte) scalarProof {
	return percentNavigationView(raw, urlCarrier, use, origin, nil, nil)
}
func percentNavigationView(raw []byte, urlCarrier bool, use destinationUse, origin []byte, views *fieldProjections, st *ragel.StreamStats) scalarProof {
	if len(raw) < 8 || len(raw) > 3*maxNumericView || findByte(raw, '%') < 0 {
		return scalarProof{}
	}
	work := raw
	var buf1 [3 * maxNumericView]byte
	if urlCarrier {
		dec, ok := views.text(raw, st, nil, false, buf1[:0])
		if !ok {
			return scalarProof{}
		}
		work = dec
		views = nil // subsequent operations consume a new layer
	}
	if len(work) < 6 {
		return scalarProof{}
	}
	if (sliceHasPrefixASCII(work, "%ff%fe") || sliceHasPrefixASCII(work, "%fe%ff")) && len(work) >= 36 && (len(work)-6)%6 == 0 {
		le := sliceHasPrefixASCII(work, "%ff%fe")
		var u16 [256]byte
		un := 0
		ok16 := true
		for i := 6; i+5 < len(work) && un < len(u16); i += 6 {
			if work[i] != '%' || work[i+3] != '%' || !isHexChar(work[i+1]) || !isHexChar(work[i+2]) || !isHexChar(work[i+4]) || !isHexChar(work[i+5]) {
				ok16 = false
				break
			}
			b0 := (decodeHexNibble(work[i+1]) << 4) | decodeHexNibble(work[i+2])
			b1 := (decodeHexNibble(work[i+4]) << 4) | decodeHexNibble(work[i+5])
			ch, hi := b0, b1
			if !le {
				ch, hi = b1, b0
			}
			if hi != 0 || ch <= 0x20 || ch >= 0x7f {
				ok16 = false
				break
			}
			u16[un] = ch
			un++
		}
		if ok16 && un >= 8 {
			if p := destinationProof(u16[:un], fetchDestination, origin); p.family != "" {
				return p
			}
		}
	}
	if urlCarrier && len(work) != len(raw) {
		if p := destinationProof(work, use, origin); p.family != "" {
			return p
		}
	}
	if p := unicodePercentNavigation(work); p.family != "" {
		return p
	}
	if len(work) <= 256 && (sliceHasPrefixASCII(work, "%c0%af%c0%af") || findByte(work, ':') > 0) {
		var ov [256]byte
		n, saw := 0, false
		for i := 0; i < len(work) && n < len(ov); i++ {
			if i+5 < len(work) && sliceHasPrefixASCII(work[i:], "%c0%af") {
				ov[n] = '/'
				n++
				i += 5
				saw = true
				continue
			}
			ov[n] = work[i]
			n++
		}
		if saw {
			if _, ok := readNavigation(ov[:n], navigationDestination); ok {
				return scalarProof{ClassOpenRedirect, "scheme_boundary"}
			}
		}
	}
	if sliceHasPrefixASCII(work, "http:%2f%2f") || sliceHasPrefixASCII(work, "https:%2f%2f") ||
		sliceHasPrefixASCII(work, "%68%74%74%70") || sliceHasPrefixASCII(work, "%48%54%54%50") ||
		(!urlCarrier && sliceHasPrefixASCII(work, "http%3a%2f%2f") && findByte(work, '&') < 0) {
		var pbuf [maxNumericView]byte
		if dec, ok := views.text(work, st, nil, false, pbuf[:0]); ok {
			if _, ok := readNavigation(dec, navigationDestination); ok {
				return scalarProof{ClassOpenRedirect, "scheme_boundary"}
			}
		}
	}
	if findByte(work, '%') < 0 {
		return scalarProof{}
	}
	var buf2 [3 * maxNumericView]byte
	dec1, ok := views.text(work, st, nil, false, buf2[:0])
	if !ok {
		return scalarProof{}
	}
	if hasEncodedLeadingSlashes(work) {
		target := dec1
		var buf3 [maxNumericView]byte
		if findByte(dec1, '%') >= 0 {
			if d2, ok2 := singlePercentDecodeUTF8(dec1, false, buf3[:0]); ok2 {
				target = d2
			}
		}
		if _, valid := readNavigation(target, navigationDestination); valid {
			return scalarProof{ClassOpenRedirect, "scheme_boundary"}
		}
	}
	if hasSelectiveEncodedSlashAt(work) {
		if r, valid := readNavigation(dec1, navigationDestination); valid && operandStarts(r.tail, "/@") {
			host, _, _ := takeOperand(r.tail[2:], '/')
			if navigationHost(host) {
				return scalarProof{ClassOpenRedirect, "authority_boundary"}
			}
		}
	}
	if p := destinationProof(dec1, use, origin); p.family == ClassOpenRedirect {
		return p
	}
	if p := concealedEndpoint(dec1); p.family != "" {
		return p
	}
	return scalarProof{}
}
