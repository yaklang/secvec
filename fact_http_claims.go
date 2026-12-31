package secvec

import (
	"net/netip"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// One instance belongs to one message. The address nearest a server need
// not be the address at the beginning of a chain. A conflict requires two
// incompatible claims in the same role or an impossible topology.
type originClaims struct {
	target, host, forwarded HeaderSeries
	firstSingle             netip.Addr
	scopeSeen               uint16
	firstChain              ipScope
	firstLength             uint64
	haveLength              bool
}

func incompatibleAuthority(a, b HeaderSeries) bool {
	if !a.Name.Present() || !b.Name.Present() || a.Ambiguous || b.Ambiguous {
		return false
	}
	if a.Name.Different(b.Name) {
		return true
	}
	x, y := a.Service, b.Service
	if x == y {
		return false
	}
	return !(x == 0 && (y == 80 || y == 443) || y == 0 && (x == 80 || x == 443))
}

func (o *originClaims) observe(h HeaderSeries, ingress bool) HTTPTrustHeaderFlags {
	t := h.Trust
	if h.Ambiguous {
		return t
	}
	switch h.ID {
	case plans.SeriesHost:
		if incompatibleAuthority(h, o.host) || incompatibleAuthority(h, o.target) || incompatibleAuthority(h, o.forwarded) {
			t |= HTTPTrustHostAuthorityConflict
		}
		if !o.host.Name.Present() {
			o.host = h
		}
	case plans.SeriesForwardedHost:
		if incompatibleAuthority(h, o.forwarded) || incompatibleAuthority(h, o.host) {
			t |= HTTPTrustHostAuthorityConflict
		}
		if !o.forwarded.Name.Present() {
			o.forwarded = h
		}
	case plans.SeriesRoute, plans.SeriesOverride:
		if h.Status != 0 || o.target.Resource.Present() && h.Resource.Different(o.target.Resource) || incompatibleAuthority(h, o.host) {
			t |= HTTPTrustRouteOverride
		}
	case plans.SeriesOrigin, plans.SeriesForwarded, plans.SeriesHops, plans.SeriesPeer:
		if ingress && h.Loopback {
			t |= HTTPTrustLoopbackSpoof
		}
		if !h.HasFirst {
			return t
		}
		first := netip.AddrFrom16(h.FirstIP).Unmap()
		scope := classifyAddrScope(first)
		if scope == ipScopeLoopback && o.scopeSeen&(1<<ipScopePublic) != 0 || scope == ipScopePublic && o.scopeSeen&(1<<ipScopeLoopback) != 0 {
			t |= HTTPTrustLoopbackSpoof | HTTPTrustMultiHeaderConflict
		}
		o.scopeSeen |= 1 << scope
		if h.ID == plans.SeriesHops {
			if o.firstChain != ipScopeUnknown && o.firstChain != scope {
				t |= HTTPTrustMultiHeaderConflict
			}
			if o.firstChain == ipScopeUnknown {
				o.firstChain = scope
			}
		}
		if h.ID == plans.SeriesOrigin {
			if !o.firstSingle.IsValid() {
				o.firstSingle = first
			}
			if o.firstSingle != first {
				other := classifyAddrScope(o.firstSingle)
				if scope == other || scope == ipScopeLoopback || other == ipScopeLoopback || scope == ipScopeMetadata || other == ipScopeMetadata {
					t |= HTTPTrustMultiHeaderConflict
				}
			}
		}
	}
	return t
}

// Framing decisions need the accepted value, not just a repeated name.
func (p *httpProtocolFacts) acceptSeries(h HeaderSeries, prop ragel.PropertyIdentity, marks uint16) {
	p.limited = p.limited || h.Ambiguous
	flags := p.claims.observe(h, p.ingress)
	if prop.Role == plans.HeaderHost && marks&plans.MarkHost != 0 {
		flags |= HTTPTrustSyntaxInjection
	}
	if prop.Role == plans.HeaderFramingAlias {
		p.incident = framingIncident
	}
	if flags != 0 {
		p.trust |= flags
		p.incident = trustIncident
		p.request.anomaly = max(p.request.anomaly, .85)
	}
	wire := h.Framing | p.pendingWire
	p.pendingWire = 0
	if h.ID == plans.SeriesLength || h.ID == plans.SeriesTransfer {
		if p.clCount > 0 && p.teCount > 0 {
			wire |= HTTPSmuggleCLTEDesync
		}
		if h.ID == plans.SeriesLength && h.Status == 0 {
			if p.claims.haveLength && p.claims.firstLength != h.Length {
				wire |= HTTPSmuggleCLConflict
			}
			if !p.claims.haveLength {
				p.claims.haveLength = true
				p.claims.firstLength = h.Length
			}
		}
		if p.teCount > 1 {
			wire |= HTTPSmuggleTEObfuscated
		}
	}
	if wire != 0 {
		p.smuggling |= wire
		p.framingConflict = true
		p.incident = framingIncident
	}
}
