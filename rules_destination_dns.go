package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"net/netip"
)

// A DNS label can describe an address without being the authority
// itself. Require two distinct encoded candidates or a resolution marker
// and a full address. A version number or a hash by itself is insufficient.
// No DNS lookups or assumptions about the current resolution are made.
func resolutionPair(host []byte) bool {
	if len(host) < 12 {
		return false
	}
	var octets [4]byte
	var last netip.Addr
	var marker, internal bool
	n := 0
	for len(host) > 0 {
		i := 0
		for i < len(host) && host[i] != '.' && host[i] != '-' {
			i++
		}
		label := host[:i]
		endsLabel := i < len(host) && host[i] == '.'
		host = host[min(len(host), i+1):]
		if eqFoldASCII(label, "rebind") || eqFoldASCII(label, "rebinding") {
			marker = true
		}
		if len(label) == 8 && endsLabel {
			hi, ok1 := parseHex16Bytes(label)
			lo, ok2 := parseHex16Bytes(label[4:])
			if ok1 && ok2 {
				addr := netip.AddrFrom4([4]byte{byte(hi >> 8), byte(hi), byte(lo >> 8), byte(lo)})
				if last.IsValid() && last != addr && findByte(host, '.') > 0 && (classifyAddrScope(last) != ipScopePublic || classifyAddrScope(addr) != ipScopePublic) {
					return true
				}
				last = addr
				n = 0
				continue
			}
		}
		last = netip.Addr{}
		if len(label) > 0 && len(label) <= 3 && fieldplan.TokenUnit(label).HasAny(fieldplan.UnitDecimal) {
			v := 0
			for _, c := range label {
				v = v*10 + int(c-'0')
			}
			if v <= 255 {
				if n == 4 {
					copy(octets[:], octets[1:])
					n--
				}
				octets[n] = byte(v)
				n++
				if n == 4 && classifyAddrScope(netip.AddrFrom4(octets)) != ipScopePublic {
					internal = true
				}
				continue
			}
		}
		n = 0
	}
	return marker && internal
}

// leadingHexLoopbackRebind detects 3-label DNS rebinding authorities whose
// leading label is a 32-bit hex-encoded loopback or cloud-metadata IPv4 address
// (e.g. 7f000001.<sld>.<tld> or a9fea9fe.<sld>.<tld>), without hardcoding any domain.
func leadingHexLoopbackRebind(host []byte) bool {
	first, rest, ok := takeOperand(host, '.')
	if !ok || len(first) != 8 {
		return false
	}
	second, third, ok2 := takeOperand(rest, '.')
	if !ok2 || len(second) < 2 || len(third) < 2 || findByte(third, '.') >= 0 {
		return false
	}
	hi, okH := parseHex16Bytes(first)
	lo, okL := parseHex16Bytes(first[4:])
	if !okH || !okL {
		return false
	}
	addr := netip.AddrFrom4([4]byte{byte(hi >> 8), byte(hi), byte(lo >> 8), byte(lo)})
	sc := classifyAddrScope(addr)
	return sc == ipScopeLoopback || sc == ipScopeMetadata
}

func cloudBucketEnumeration(host, path []byte) bool {
	s3Root := eqFoldASCII(host, "s3.amazonaws.com")
	s3VHost := !s3Root && hasSuffixFoldASCII(host, ".s3.amazonaws.com")
	gcsRoot := eqFoldASCII(host, "storage.googleapis.com")
	gcsVHost := !gcsRoot && hasSuffixFoldASCII(host, ".storage.googleapis.com")
	azureBlob := hasSuffixFoldASCII(host, ".blob.core.windows.net")
	if !s3Root && !s3VHost && !gcsRoot && !gcsVHost && !azureBlob {
		return false
	}
	objPath, query, hasQ := takeOperand(path, '?')
	objPath, _, _ = takeOperand(objPath, '#')
	if hasQ {
		query, _, _ = takeOperand(query, '#')
		if hasToken(query, "x-amz-signature=") || hasToken(query, "x-goog-signature=") ||
			hasToken(query, "signature=") || hasToken(query, "&sig=") || sliceHasPrefixASCII(query, "sig=") {
			return false
		}
		for len(query) > 0 {
			pair, next, _ := takeOperand(query, '&')
			query = next
			k, v, hasEq := takeOperand(pair, '=')
			if eqFoldASCII(k, "list-type") && hasEq && len(v) > 0 {
				return true
			}
			if eqFoldASCII(k, "comp") && hasEq && eqFoldASCII(v, "list") {
				return true
			}
			if eqFoldASCII(k, "restype") && hasEq && eqFoldASCII(v, "container") {
				return true
			}
		}
		return false
	}
	if (s3VHost || gcsVHost) && (len(objPath) == 0 || string(objPath) == "/") {
		return true
	}
	if (s3Root || gcsRoot) && len(objPath) > 2 && objPath[0] == '/' && objPath[len(objPath)-1] == '/' &&
		findByte(objPath[1:len(objPath)-1], '/') < 0 {
		return true
	}
	return false
}

func k8sInternalNamespaceService(host, port, path []byte, explicit bool) bool {
	if !explicit || string(port) == "80" || string(port) == "443" {
		return false
	}
	dot := findByte(host, '.')
	if dot <= 0 || findLastByte(host, '.') != dot {
		return false
	}
	if !sliceHasPrefixASCII(path, "/api/v1/namespaces") && !sliceHasPrefixASCII(path, "/api/v1/secrets") &&
		!sliceHasPrefixASCII(path, "/api/v1/pods") {
		return false
	}
	ns := host[dot+1:]
	if eqFoldASCII(ns, "invalid") || eqFoldASCII(ns, "example") || eqFoldASCII(ns, "test") {
		return false
	}
	return eqFoldASCII(host[:dot], string(ns)) || len(ns) >= 5
}

func internalResolutionPath(path []byte) bool {
	idx := seekToken(path, "/resolve/")
	if idx < 0 {
		return false
	}
	target := path[idx+len("/resolve/"):]
	target, _, _ = takeOperand(target, '?')
	target, _, _ = takeOperand(target, '/')
	if len(target) == 0 || !mayBeTrustIPAuthority(target) {
		return false
	}
	p := parseTrustIPToken(target, false, false)
	return p.valid && (p.scope == ipScopeLoopback || p.scope == ipScopePrivate || p.scope == ipScopeMetadata)
}

// An internal service namespace is meaningful with its control-plane
// port or management route, not where a label merely contains a keyword.
func serviceAuthority(auth, path []byte) bool {
	h := destinationHost.Inspect(auth)
	return projectedService(auth, path, &h)
}

func projectedService(auth, path []byte, h *ragel.HostFacts) bool {
	explicit := h.Colon >= 0
	if !h.Qualified || h.Rooted || explicit && (!h.DecimalPort || h.PaddedPort) {
		return false
	}
	host := auth[:h.NameEnd]
	var port []byte
	if explicit {
		port = auth[h.Colon+1:]
	}
	if isSSRFRebindingOrInternalServiceHost(auth) || resolutionPair(host) || leadingHexLoopbackRebind(host) {
		return true
	}
	if cloudBucketEnumeration(host, path) {
		return true
	}
	if k8sInternalNamespaceService(host, port, path, explicit) {
		return true
	}
	if internalResolutionPath(path) {
		return true
	}
	if hasSuffixFoldASCII(host, ".service.consul") || hasSuffixFoldASCII(host, ".node.consul") || hasSuffixFoldASCII(host, ".consul") {
		return managementPath(path) || sliceHasPrefixASCII(path, "/v1/") || explicit && string(port) != "80" && string(port) != "443"
	}
	if hasSuffixFoldASCII(host, ".svc.cluster.local") || hasSuffixFoldASCII(host, ".svc") || hasSuffixFoldASCII(host, ".kube-system") {
		return managementPath(path) || explicit && string(port) != "80" && string(port) != "443"
	}
	return false
}
