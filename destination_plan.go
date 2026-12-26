package secvec

import "github.com/yaklang/minirehs/ragel"

// The vocabulary, script ranges and evidence thresholds are policy.
// Label boundaries, port syntax and ACE decoding belong to the host plan.
const (
	domainInterior = 1 << iota
	domainPrefix
	domainACE
)

const (
	latinLabel = iota
	greekOrCyrillicLabel
)

var destinationHost = func() *ragel.HostPlan {
	p, err := ragel.CompileHostPlan(ragel.HostSpec{
		Labels: []string{
			"(?i:com|net|org|edu|gov|example)",
			"(?i:example-.+)",
			"(?i:xn--..+)",
		},
		Decoded: []ragel.HostRuneRange{
			{Lo: 'a', Hi: 'z', Bit: latinLabel}, {Lo: 'A', Hi: 'Z', Bit: latinLabel},
			{Lo: 0xc0, Hi: 0x24f, Bit: latinLabel}, {Lo: 0x1e00, Hi: 0x1eff, Bit: latinLabel},
			{Lo: 0x370, Hi: 0x3ff, Bit: greekOrCyrillicLabel}, {Lo: 0x400, Hi: 0x52f, Bit: greekOrCyrillicLabel},
		},
	})
	if err != nil {
		panic(err)
	}
	return p
}()

func qualifiedHost(h *ragel.HostFacts) bool {
	return h.Qualified && !h.Rooted && h.Colon < 0
}

func acceptsNavigationHost(auth []byte, h *ragel.HostFacts, allowTrailingDot bool) bool {
	if len(auth) < 3 {
		return false
	}
	if h.Bracketed {
		return h.Close >= 2 && parseTrustIPToken(auth, false, false).valid
	}
	if h.Colon >= 0 && (!h.DecimalPort || h.PaddedPort) || h.Rooted && (!allowTrailingDot || h.NameEnd < 4) || !h.Qualified {
		return false
	}
	if h.AlphaFinal && h.NameEnd-h.Last >= 2 || h.Final&domainACE != 0 {
		return true
	}
	return parseTrustIPToken(auth, false, false).valid
}

func interiorDomain(h *ragel.HostFacts) bool {
	return h.Labels >= 3 && h.Labels <= 12 && (h.Interior&domainPrefix != 0 || h.Deep&domainInterior != 0)
}

func mixedIDN(h *ragel.HostFacts) bool {
	return h.Decoded&(1<<greekOrCyrillicLabel) != 0 && (h.Labels >= 2 || h.Rooted || h.Decoded&(1<<latinLabel) != 0)
}
