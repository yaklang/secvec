package secvec

import (
	"net/netip"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

func addressComponent(p ragel.SpanComponent, mixed bool) bool {
	if p.Width == 0 {
		return false
	}
	if p.Classes&vecplan.ServiceName != 0 || mixed && p.Classes&vecplan.LocalName != 0 {
		return true
	}
	if p.Colons == 1 && (p.PortWidth < 1 || p.PortWidth > 5 || p.Port == 0 || p.Port > 65535) {
		return false
	}
	if p.Classes&vecplan.ServiceAddress != 0 && (p.Colons > 0 || mixed) {
		return true
	}
	if p.Status == 0 && p.Runes > 0 && !p.OutsideASCIIClass {
		return true
	}
	if p.Colons > 1 {
		return false
	}
	f := p.Number
	ip, ok := f.Packed()
	if !ok || f.Longest > 16 {
		return false
	}
	scope := classifyAddrScope(netip.AddrFrom4([4]byte{byte(ip >> 24), byte(ip >> 16), byte(ip >> 8), byte(ip)}))
	changed := f.Count != 4 || f.LeadingZero || f.Hex || p.LeadingZeroPort && p.PortWidth > 1
	local := scope == ipScopePrivate || scope == ipScopeLoopback
	return scope == ipScopeMetadata || mixed && (local || changed) || changed && local
}

func (t witnessTerms) address(c vecplan.ContainerFacts, a ragel.FlowActions, tr ragel.TrackKind) (bool, bool) {
	for _, decoded := range [...]bool{false, true} {
		for i := 0; i < 5; i++ {
			f, count, ok := c.AddressValues(a, tr, decoded, i)
			if !ok {
				return false, false
			}
			if i >= count || decoded && (i == 4 || f.Start >= 1024) {
				break
			}
			if f.Status&ragel.Overflow != 0 || decoded && f.End > 1024 {
				return false, false
			}
			for j := 0; j < f.Count; j++ {
				if addressComponent(f.Parts[j], f.Count > 1) {
					return true, true
				}
			}
		}
	}
	return false, true
}
