package secvec

import (
	"net/netip"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

const (
	internalService  = "ssrf_rebinding_or_internal_service"
	metadataAddress  = "ssrf_cloud_metadata_target"
	alternateAddress = "ssrf_obfuscated_ip_authority"
)

func dottedScope(v uint32) ipScope {
	return classifyAddrScope(netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}))
}

func addressComponent(p ragel.SpanComponent, mixed bool) string {
	escaped := p.Layers != 0
	if p.Width == 0 || p.Status != 0 {
		return ""
	}
	if escaped && p.Classes&vecplan.LocalName != 0 {
		return alternateAddress
	}
	if !escaped && p.Classes&vecplan.ServiceName != 0 || mixed && p.Classes&vecplan.LocalName != 0 {
		return internalService
	}
	if p.Colons == 1 && (p.PortWidth < 1 || p.PortWidth > 5 || p.Port == 0 || p.Port > 65535) {
		return ""
	}
	if p.Classes&vecplan.ServiceAddress != 0 && (p.Colons > 0 || mixed) {
		return metadataAddress
	}
	if p.Status == 0 && p.Runes > 0 && !p.OutsideASCIIClass {
		return alternateAddress
	}
	if a := p.Address; !escaped && a.HasLabels && a.LabelEnd <= 64 {
		suffix := p.Width - a.LabelEnd
		if p.Colons == 1 {
			suffix -= p.PortWidth + 1
		}
		if p.Classes&vecplan.ServiceShortSuffix != 0 && suffix == 7 || p.Classes&vecplan.ServiceLongSuffix != 0 && suffix == 9 {
			if scope := dottedScope(a.LabelValue); scope == ipScopeLoopback || scope == ipScopeMetadata || scope == ipScopePrivate {
				return internalService
			}
		}
	}
	if p.Colons > 1 {
		if x := p.Address; x.Valid6 {
			ip := netip.AddrFrom16(x.IPv6)
			scope := classifyAddrScope(ip)
			changed := x.PaddedPort || escaped || ip.Is4In6() && !x.Dotted
			if !ip.Is4In6() && [12]byte(x.IPv6[:12]) == ([12]byte{}) {
				tail := [4]byte(x.IPv6[12:])
				if tail[0]|tail[1]|tail[2] != 0 || tail[3] > 1 {
					scope = classifyAddrScope(netip.AddrFrom4(tail))
					changed = true
				}
			}
			if scope == ipScopeMetadata {
				return metadataAddress
			}
			local := scope == ipScopeLoopback || scope == ipScopePrivate
			if mixed && (local || changed) || changed && local {
				return alternateAddress
			}
		}
		return ""
	}
	f := p.Number
	ip, ok := f.Packed()
	if !ok || f.Longest > 16 {
		return ""
	}
	scope := dottedScope(ip)
	changed := escaped || f.Count != 4 || f.LeadingZero || f.Hex || p.LeadingZeroPort && p.PortWidth > 1
	local := scope == ipScopePrivate || scope == ipScopeLoopback
	if scope == ipScopeMetadata {
		return metadataAddress
	}
	if mixed && (local || changed) || changed && local {
		return alternateAddress
	}
	return ""
}

func (t witnessTerms) address(c vecplan.ContainerFacts, a ragel.FlowActions, tr ragel.TrackKind) (string, bool) {

	for _, decoded := range [...]bool{false, true} {
		for i := 0; i < 5; i++ {
			f, count, ok := c.AddressValues(a, tr, decoded, i)
			if !ok {
				return "", false
			}
			if i >= count || decoded && (i == 4 || f.Start >= 1024) {
				break
			}
			if f.Status&ragel.Overflow != 0 || decoded && f.End > 1024 {
				return "", false
			}
			if f.FollowedBySplit && f.Count == 1 && addressComponent(f.Parts[0], true) != "" {
				return "ssrf_fragment_authority_differential", true
			}
			for j := 0; j < f.Count; j++ {

				if label := addressComponent(f.Parts[j], f.Count > 1); label != "" {
					if f.FirstSplit && (j == 0 || !f.LastSplit || f.Parts[1].Width == 0) {
						return "ssrf_backslash_authority_differential", true
					}
					if f.LastSplit {
						return "ssrf_userinfo_authority_differential", true
					}
					return label, true
				}
			}
		}
	}
	return "", true
}
