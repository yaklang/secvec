package secvec

import (
	"github.com/yaklang/minirehs/ragel"
)

// A destination is a whole scalar, never a substring in a document,
// authority-like field name, or sequence of fragments from multiple tracks.
type destinationUse uint8

const (
	incidentalDestination destinationUse = iota
	fetchDestination
	navigationDestination
)

func destinationProof(b []byte, use destinationUse, origin []byte) scalarProof {
	return (*referenceField)(nil).proof(b, use, origin)
}

func (r *referenceField) proof(b []byte, use destinationUse, origin []byte) scalarProof {
	if len(b) < 6 || len(b) > maxProofBytes {
		return scalarProof{}
	}
	if r == nil {
		r = &referenceField{}
	}
	f := r.read(b)
	if projectedEndpoint(b, use, f) {
		return scalarProof{ClassSSRF, "internal_endpoint"}
	}
	if edge := projectedNavigationEdge(b, use, origin, f); edge != "" {
		if edge == "delegated_service" {
			return scalarProof{ClassSSRF, edge}
		}
		return scalarProof{ClassOpenRedirect, edge}
	}
	return scalarProof{}
}

func projectedRelativeEndpoint(b []byte, f *ragel.ReferenceFacts) bool {
	if f.DirectDirty || f.PathSpace || len(b)-f.Direct < 3 || f.Limit <= f.Direct || f.Limit-f.Direct > 128 {
		return false
	}
	auth := b[max(f.Direct, f.DirectAt+1):f.Limit]
	if len(auth) == 0 || !mayBeTrustIPAuthority(auth) {
		return false
	}
	addr := parseTrustIPToken(auth, false, false)
	return addr.valid && (addr.scope == ipScopeLoopback || addr.scope == ipScopeMetadata)
}

var (
	sensitiveLocalFileURIPrefix = func() *ragel.ASCIIClassifier {
		c, err := ragel.CompileASCIIClassifier([]string{
			`(?i:/etc/(?:passwd|shadow|hosts|group|crontab)|/proc/(?:self|1)/|/var/run/docker\.sock|/run/docker\.sock|/var/run/secrets/kubernetes\.io/|/android_asset/|/c:/windows/|/windows/(?:win\.ini|system32/))`,
		}, 512)
		if err != nil {
			panic(err)
		}
		return c
	}()
	dictCommandVerbPrefix = func() *ragel.ASCIIClassifier {
		c, err := ragel.CompileASCIIClassifier([]string{
			`(?i:/(?:get|post|put|delete|head|info|stats|config|auth|set|eval) )`,
		}, 256)
		if err != nil {
			panic(err)
		}
		return c
	}()
	encodedLeadingSlashPrefix = func() *ragel.ASCIIClassifier {
		c, err := ragel.CompileASCIIClassifier([]string{
			`(?i:%2f%2f|%5c%5c|/%5c|%5c/|%2f%5c|%5c%2f|%2f\\|\\%2f|%252f%252f|%255c%255c)`,
		}, 256)
		if err != nil {
			panic(err)
		}
		return c
	}()
)

func sensitiveLocalFileURI(path []byte) bool {
	for _, c := range path {
		if c <= ' ' || c == 127 || c == '<' || c == '>' || c == '"' || c == '\'' {
			return false
		}
	}
	bits, _ := sensitiveLocalFileURIPrefix.LongestPrefix(path)
	return bits != 0
}

func dictCommandVerbPath(path []byte) bool {
	bits, _ := dictCommandVerbPrefix.LongestPrefix(path)
	return bits != 0
}

func internalUserSegment(b []byte, f *ragel.ReferenceFacts) bool {
	for i := f.Start; i < f.At; {
		end := f.NextAt(i)
		if end < i {
			break
		}
		seg := b[i:end]
		if len(seg) > 0 && mayBeTrustIPAuthority(seg) {
			p := parseTrustIPToken(seg, false, false)
			if p.valid && (p.scope == ipScopeLoopback || p.scope == ipScopePrivate || p.scope == ipScopeMetadata) {
				return true
			}
		}
		i = end + 1
	}
	return false
}

func internalEndpoint(b []byte, use destinationUse) bool {
	f := destinationSyntax.Read(b)
	return projectedEndpoint(b, use, &f)
}

func projectedEndpoint(b []byte, use destinationUse, f *ragel.ReferenceFacts) bool {
	if f.Direct < 0 {
		return false
	}
	if f.Relative {
		return projectedRelativeEndpoint(b, f)
	}
	if f.Scheme&referenceSocket != 0 {
		return localSocketTarget(b[f.Direct:])
	}
	if f.Scheme&referenceFile != 0 {
		return f.Direct < len(b) && b[f.Direct] == '/' && sensitiveLocalFileURI(b[f.Direct:])
	}
	if f.Status != 0 || f.DirectDirty || f.Direct != f.Start || f.Limit <= f.Start || f.Limit-f.Start > 320 {
		return false
	}
	web := f.Scheme&referenceWeb != 0
	dictOrGopher := f.Scheme&referenceCommand != 0
	fileTransfer := f.Scheme&referenceTransfer != 0
	path := b[f.Limit:]
	if f.PathSpace && (!dictOrGopher || !dictCommandVerbPath(path)) {
		return false
	}
	if f.At >= 0 && internalUserSegment(b, f) {
		return true
	}
	auth := b[max(f.Start, f.At+1):f.Limit]
	if len(auth) == 0 {
		return false
	}
	h := &f.Host
	if dictOrGopher && h.DecimalPort && !h.PaddedPort && infrastructurePort(auth[h.Colon+1:]) && len(path) > 1 && path[0] == '/' {
		return true
	}
	authCheck := auth
	var dotBuf [128]byte
	if len(auth) >= 8 && len(auth) <= len(dotBuf) && auth[0] >= '0' && auth[0] <= '9' {
		hostPart := auth
		if h.Colon >= 0 {
			hostPart = auth[:h.Colon]
		}
		if len(hostPart) > 4 && hostPart[len(hostPart)-1] == '.' && hostPart[len(hostPart)-2] != '.' {
			n := copy(dotBuf[:], hostPart[:len(hostPart)-1])
			if h.Colon >= 0 {
				n += copy(dotBuf[n:], auth[h.Colon:])
			}
			authCheck = dotBuf[:n]
		}
	}
	if !mayBeTrustIPAuthority(authCheck) {
		return projectedService(auth, path, h)
	}
	addr := parseTrustIPToken(authCheck, false, false)
	if !addr.valid {
		return projectedService(auth, path, h)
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
	hostOnly := auth
	if h.Colon >= 0 {
		hostOnly = auth[:h.Colon]
	}
	if eqFoldASCII(hostOnly, "localhost.localdomain") || eqFoldASCII(hostOnly, "localhost.localdomain.") {
		return true
	}
	// A bare local address can be a development origin, health link or
	// telemetry. Require an independent service or request target role.
	if managementPath(path) || use == fetchDestination && (addr.addr.IsValid() || addr.literalLoopback) && len(path) > 0 && path[0] == '/' {
		return true
	}
	if i := h.LastColon; i >= 0 && h.LastClose < i {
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
		f := destinationSyntax.Read(out)
		if projectedEndpoint(out, fetchDestination, &f) {
			return scalarProof{ClassSSRF, "obscured_endpoint"}
		}
		if n > 11 && sliceHasPrefixASCII(out, "javascript:") && !sliceHasPrefixASCII(raw, "javascript:") && browserActionCall(out[11:]) {
			return scalarProof{ClassXSS, "script_destination"}
		}
		if r, ok := projectNavigation(out, &f, navigationDestination, true); ok {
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
