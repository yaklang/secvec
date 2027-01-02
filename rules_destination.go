package secvec

import (
	"unicode/utf8"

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
	bits, _ := encodedLeadingSlashPrefix.LongestPrefix(b)
	return bits != 0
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

func percentNavigationPreDecode(work []byte, urlCarrier bool) scalarProof {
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
			if p := destinationProof(u16[:un], fetchDestination, nil); p.family != "" {
				return p
			}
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
		if len(work) <= len(pbuf) {
			if dec, ok := singlePercentDecodeUTF8(work, false, pbuf[:0]); ok {
				if _, ok := readNavigation(dec, navigationDestination); ok {
					return scalarProof{ClassOpenRedirect, "scheme_boundary"}
				}
			}
		}
	}
	return scalarProof{}
}

func mayConcealEndpointBytes(b []byte) bool {
	if len(b) < 8 {
		return false
	}
	if b[0] == '\\' {
		return true
	}
	if len(b) > maxNumericView {
		return false
	}
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c == '\r' || (c >= 0xc0 && scalarFoldAllowedLeadMask3&(uint64(1)<<(c-192)) != 0) {
			return true
		}
	}
	return false
}

// evalPercentNavPair evaluates both (urlCarrier=true, false) for incidentalDestination
// and (if both empty) navigationDestination while reusing already-decoded pctDec,
// parsed rfPct, and already-evaluated pPctInc (incidentalDestination on pctDec).
func evalPercentNavPair(raw, pctDec []byte, rfPct *referenceField, pPctInc scalarProof) (pT, pF scalarProof, nav bool) {
	if len(raw) < 8 || len(raw) > 3*maxNumericView {
		return scalarProof{}, scalarProof{}, false
	}
	if len(pctDec) >= 6 && findByte(pctDec, '%') < 0 {
		// Single-layer %XX: pctDec == dec1 for urlCarrier=false and work for urlCarrier=true!
		if len(pctDec) != len(raw) {
			pT = pPctInc
		}
		pF = percentNavigationPreDecode(raw, false)
		if pF.family == "" {
			if hasEncodedLeadingSlashes(raw) {
				if _, valid := readNavigation(pctDec, navigationDestination); valid {
					pF = scalarProof{ClassOpenRedirect, "scheme_boundary"}
				}
			}
			if pF.family == "" && hasSelectiveEncodedSlashAt(raw) {
				if r, valid := readNavigation(pctDec, navigationDestination); valid && operandStarts(r.tail, "/@") {
					host, _, _ := takeOperand(r.tail[2:], '/')
					if navigationHost(host) {
						pF = scalarProof{ClassOpenRedirect, "authority_boundary"}
					}
				}
			}
			if pF.family == "" {
				if pPctInc.family == ClassOpenRedirect {
					pF = pPctInc
				} else if mayConcealEndpointBytes(pctDec) {
					if p := concealedEndpoint(pctDec); p.family != "" {
						pF = p
					}
				}
			}
		}
		if pT.family != "" || pF.family != "" {
			return pT, pF, false
		}
		pNav := rfPct.proof(pctDec, navigationDestination, nil)
		if len(pctDec) != len(raw) {
			pT = pNav
		}
		if pNav.family == ClassOpenRedirect {
			pF = pNav
		}
		return pT, pF, true
	}
	// Multi-layer %XX (pctDec contains '%' or decode failed): decode dec2 once and share
	// referenceField across incidental and navigation queries for both urlCarrier modes.
	var dec2Buf [3 * maxNumericView]byte
	var dec2 []byte
	var okDec2 bool
	var rfDec2 referenceField
	var preT, preF scalarProof
	if len(pctDec) >= 6 {
		preT = percentNavigationPreDecode(pctDec, true)
		if findByte(pctDec, '%') >= 0 {
			dec2, okDec2 = singlePercentDecodeUTF8(pctDec, false, dec2Buf[:0])
		}
	}
	preF = percentNavigationPreDecode(raw, false)

	evalTier := func(work, dec []byte, rfDec *referenceField, pre scalarProof, urlCarrier bool, use destinationUse) scalarProof {
		if len(work) < 6 {
			return scalarProof{}
		}
		if urlCarrier && len(work) != len(raw) {
			if use == incidentalDestination {
				if pPctInc.family != "" {
					return pPctInc
				}
			} else if p := rfPct.proof(work, use, nil); p.family != "" {
				return p
			}
		}
		if pre.family != "" {
			return pre
		}
		if len(dec) == 0 {
			return scalarProof{}
		}
		if hasEncodedLeadingSlashes(work) {
			target := dec
			var buf3 [maxNumericView]byte
			if findByte(dec, '%') >= 0 && len(dec) <= len(buf3) {
				if d3, ok3 := singlePercentDecodeUTF8(dec, false, buf3[:0]); ok3 {
					target = d3
				}
			}
			if _, valid := readNavigation(target, navigationDestination); valid {
				return scalarProof{ClassOpenRedirect, "scheme_boundary"}
			}
		}
		if hasSelectiveEncodedSlashAt(work) {
			if r, valid := readNavigation(dec, navigationDestination); valid && operandStarts(r.tail, "/@") {
				host, _, _ := takeOperand(r.tail[2:], '/')
				if navigationHost(host) {
					return scalarProof{ClassOpenRedirect, "authority_boundary"}
				}
			}
		}
		if p := rfDec.proof(dec, use, nil); p.family == ClassOpenRedirect {
			return p
		}
		if mayConcealEndpointBytes(dec) {
			if p := concealedEndpoint(dec); p.family != "" {
				return p
			}
		}
		return scalarProof{}
	}

	var dec2Slice []byte
	if okDec2 {
		dec2Slice = dec2
	}
	if len(pctDec) >= 6 {
		pT = evalTier(pctDec, dec2Slice, &rfDec2, preT, true, incidentalDestination)
	}
	pF = evalTier(raw, pctDec, rfPct, preF, false, incidentalDestination)
	if pT.family != "" || pF.family != "" {
		return pT, pF, false
	}
	if len(pctDec) >= 6 {
		pT = evalTier(pctDec, dec2Slice, &rfDec2, preT, true, navigationDestination)
	}
	pF = evalTier(raw, pctDec, rfPct, preF, false, navigationDestination)
	return pT, pF, true
}

func percentNavigationScalar(raw []byte, urlCarrier bool, use destinationUse) scalarProof {
	if len(raw) < 8 || len(raw) > 3*maxNumericView || findByte(raw, '%') < 0 {
		return scalarProof{}
	}
	work := raw
	var buf1 [3 * maxNumericView]byte
	if urlCarrier {
		dec, ok := singlePercentDecodeUTF8(raw, false, buf1[:0])
		if !ok {
			return scalarProof{}
		}
		work = dec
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
			if p := destinationProof(u16[:un], fetchDestination, nil); p.family != "" {
				return p
			}
		}
	}
	if urlCarrier && len(work) != len(raw) {
		if p := destinationProof(work, use, nil); p.family != "" {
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
		if len(work) <= len(pbuf) {
			if dec, ok := singlePercentDecodeUTF8(work, false, pbuf[:0]); ok {
				if _, ok := readNavigation(dec, navigationDestination); ok {
					return scalarProof{ClassOpenRedirect, "scheme_boundary"}
				}
			}
		}
	}
	if findByte(work, '%') < 0 {
		return scalarProof{}
	}
	var buf2 [3 * maxNumericView]byte
	dec1, ok := singlePercentDecodeUTF8(work, false, buf2[:0])
	if !ok {
		return scalarProof{}
	}
	if hasEncodedLeadingSlashes(work) {
		target := dec1
		var buf3 [maxNumericView]byte
		if findByte(dec1, '%') >= 0 && len(dec1) <= len(buf3) {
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
	if p := destinationProof(dec1, use, nil); p.family == ClassOpenRedirect {
		return p
	}
	if p := concealedEndpoint(dec1); p.family != "" {
		return p
	}
	return scalarProof{}
}
