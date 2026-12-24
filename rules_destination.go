package secvec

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

func internalEndpoint(b []byte, use destinationUse) bool {
	scheme, _, ok := takeOperand(b[:min(len(b), 17)], ':')
	if !ok || len(scheme) < 2 {
		return false
	}
	rest := b[len(scheme)+1:]
	if !operandStarts(rest, "//") {
		return false
	}
	if eqFoldASCII(scheme, "unix") || eqFoldASCII(scheme, "http+unix") {
		return localSocketTarget(rest[2:])
	}
	web := eqFoldASCII(scheme, "http") || eqFoldASCII(scheme, "https")
	if !web && !isAllowedSSRFScheme(scheme) && !eqFoldASCII(scheme, "redis") && !eqFoldASCII(scheme, "mysql") &&
		!eqFoldASCII(scheme, "postgresql") && !eqFoldASCII(scheme, "mongodb") && !eqFoldASCII(scheme, "ftp") {
		return false
	}
	rest = rest[2:]
	end := len(rest)
	for i, c := range rest {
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
	if i := findLastByte(auth, '@'); i >= 0 {
		auth = auth[i+1:]
	}
	if len(auth) == 0 {
		return false
	}
	if !mayBeTrustIPAuthority(auth) {
		return serviceAuthority(auth, path)
	}
	addr := parseTrustIPToken(auth, false, false)
	if !addr.valid {
		return serviceAuthority(auth, path)
	}
	if addr.scope == ipScopePublic || addr.scope == ipScopeUnknown {
		return false
	}
	if !web || addr.scope == ipScopeMetadata || addr.obfuscated && !addr.literalLoopback {
		return true
	}
	// A bare local address can be a development origin, health link or
	// telemetry. Require an independent service or request target role.
	if managementPath(path) || use == fetchDestination && addr.addr.IsValid() && len(path) > 0 && path[0] == '/' {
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
		"9090", "9200", "9300", "10250", "10255", "11211", "15000", "27017":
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
		if r, ok := readNavigation(out, navigationDestination); ok {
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
