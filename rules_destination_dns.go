package secvec

import "net/netip"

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
		if len(label) > 0 && len(label) <= 3 && decimalWord(label) {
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

// An internal service namespace is meaningful with its control-plane
// port or management route, not where a label merely contains a keyword.
func serviceAuthority(auth, path []byte) bool {
	host, port, explicit := takeOperand(auth, ':')
	if explicit && !connectionPort(port) {
		return false
	}
	if !qualifiedName(host) {
		return false
	}
	if resolutionPair(host) {
		return true
	}
	if hasSuffixFoldASCII(host, ".svc.cluster.local") || hasSuffixFoldASCII(host, ".svc") || hasSuffixFoldASCII(host, ".kube-system") {
		return managementPath(path) || explicit && string(port) != "80" && string(port) != "443"
	}
	return false
}
