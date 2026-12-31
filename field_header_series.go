package secvec

import (
	"net/netip"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// HeaderSeries is an owned, bounded reduction. Client, intermediary
// and placeholder positions do not make interchangeable assertions.
// None of these identities grants access or bypasses other observations.
type HeaderSeries struct {
	AgentMask                               uint64
	AuthorityWidth                          int
	CanonicalOrigin                         bool
	ID, Word                                uint16
	Count                                   int
	Status                                  ragel.GrammarStatus
	Name, Resource                          ragel.AtomKey
	Service                                 uint16
	FirstIP                                 [16]byte
	HasFirst                                bool
	Length                                  uint64
	Absolute, Conflict, Loopback, Ambiguous bool
	Trust                                   HTTPTrustHeaderFlags
	Framing                                 HTTPSmugglingFlags
}

func readHeaderSeries(o ragel.FlowOutput) (h HeaderSeries) {
	var facts ragel.SeriesFacts
	if !o.CopySeries(&facts) {
		return
	}
	h.ID, h.Status, h.Count = facts.ID, facts.Status, facts.Count
	h.Name, h.Resource, h.Service, h.Absolute = facts.Name, facts.Resource, facts.Service, facts.Absolute
	h.Conflict = facts.Conflict
	if h.ID == plans.SeriesAgent && h.Status == 0 {
		h.AgentMask = facts.Terms[0]
	}
	if h.ID == plans.SeriesOriginURI {
		if x, _, _, ok := o.Locator(); ok && x.Status == 0 && x.Start >= 0 && x.End > x.Start && x.End <= facts.Width {
			h.AuthorityWidth = x.End - x.Start
			h.CanonicalOrigin = x.Scheme != 0 && x.Host.Qualified && x.Host.LDHName && !x.Dirty && !x.Space && !x.Leading && !x.Changed && !x.Encoded && !x.Gapped && x.At < 0 && x.End == facts.Width
		}
	}
	h.Ambiguous = h.Status&(ragel.Partial|ragel.Overflow|ragel.Pending|ragel.Truncated) != 0
	if h.Ambiguous {
		return
	}
	switch h.ID {
	case plans.SeriesAttribute:
		if h.Count == 1 && h.Status == 0 {
			h.Word = facts.Atoms[0].Word
		}
	case plans.SeriesLength:
		h.Length = facts.Atoms[0].Number
		if h.Conflict || h.Count > 1 && h.Status&ragel.Invalid != 0 || facts.Key.Forms != 0 {
			h.Framing |= HTTPSmuggleCLConflict
		}
	case plans.SeriesTransfer:
		if h.Count != 1 {
			h.Framing |= HTTPSmuggleTEObfuscated
		}
		for i := 0; i < h.Count; i++ {
			x := facts.Atoms[i]
			if x.Invalid || x.Word == 0 && (h.Count > 1 || facts.Key.Forms != 0) || x.Word != 0 && (x.Word == plans.TransferChunked) != (i+1 == h.Count) {
				h.Framing |= HTTPSmuggleTEObfuscated
			}
		}
	case plans.SeriesHost, plans.SeriesForwardedHost:
		if h.Status&ragel.Invalid != 0 {
			h.Trust |= HTTPTrustSyntaxInjection
			if h.ID == plans.SeriesForwardedHost {
				h.Trust |= HTTPTrustHostAuthorityConflict
			}
		}
	case plans.SeriesHops, plans.SeriesOrigin, plans.SeriesPeer, plans.SeriesForwarded:
		if h.Status&ragel.Invalid != 0 {
			h.Trust |= HTTPTrustSyntaxInjection
		}
		for i := 0; i < h.Count; i++ {
			a := facts.Atoms[i]
			if a.Invalid || a.Placeholder {
				continue
			}
			var ip netip.Addr
			if a.V4 {
				ip = netip.AddrFrom4([4]byte(a.Address[12:]))
			} else if a.V6 {
				ip = netip.AddrFrom16(a.Address).Unmap()
			} else {
				continue
			}
			if a.Alternate {
				h.Trust |= HTTPTrustObfuscatedIP
			}
			scope := classifyAddrScope(ip)
			if i == 0 {
				h.FirstIP, h.HasFirst = ip.As16(), true
			}
			switch scope {
			case ipScopeMetadata:
				h.Trust |= HTTPTrustMetadataTarget
			case ipScopeLoopback:
				h.Loopback = true
				if h.ID == plans.SeriesPeer {
					h.Trust |= HTTPTrustLoopbackSpoof
				}
			case ipScopePublic:
				if h.Loopback {
					h.Trust |= HTTPTrustLoopbackSpoof | HTTPTrustMultiHeaderConflict
				}
			}
		}
	}
	return
}
