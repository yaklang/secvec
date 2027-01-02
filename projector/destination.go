package projector

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// Origin is independent of field spelling. The same committed child
// facts may be interpreted in a different route without another scan.
type Origin struct {
	Host, Domain uint64
	Carrier      bool
}

// Destination is the policy projection of one spelling, prior to ranking.
type Destination struct {
	ragel.ReferencePoint
	ViewLen, TailLen                                                           int
	TailFirstByte                                                              byte
	HostHash, DomainHash, HostSuffixBits, PathFirstSegHits                     uint64
	PathPrefixHits                                                             [2]uint64
	RefFormKind                                                                uint8
	HasExplicitPort, HasBracketHost, UserHasColon, UserHasInternalIP           bool
	HostIsLocalDomain, HasHexIPv4Label, HasSocketPath, PathStartsV1            bool
	StartsHTTP, StartsHTTPS, RootStartsHTTP, RootStartsHTTPS                   bool
	HeaderSplitMatched, WrapperMatched, DelegatedMatched, DelegatedInternalIP  bool
	FragmentHasHostSuffix, QueryHasHostSuffix, TailDoubleSlashHost, TailAtHost bool
}

func (o Origin) matches(a *ragel.ReferenceNode) bool {
	return o.Host != 0 && (o.Host == a.HostHash || a.DomainHash != 0 && o.Domain == a.DomainHash)
}

func (o Origin) form(a *ragel.ReferenceNode, sameAllowed bool) uint8 {
	ip := &a.IP
	if ip.Valid && (ip.Scope == ragel.IPScopeMetadata || ip.Scope == ragel.IPScopeCGNAT ||
		(ip.Scope == ragel.IPScopeLoopback || ip.Scope == ragel.IPScopePrivate) && (ip.Obfuscated || ip.HasPort || a.Scheme&vecplan.ReferenceWeb == 0)) {
		return 2
	}
	if !a.Qualified && !ip.Valid || a.Relative && a.Count < 2 && !a.Changed && !a.Gapped && !a.Upper ||
		o.matches(a) || !sameAllowed && a.SamePrefix {
		return 0
	}
	return 1
}

func (o Origin) alternate(z *ragel.ReferenceSections) uint8 {
	if z.ViewLen < 6 || z.ViewLen > 1024 {
		return 0
	}
	if z.LeadingDomain {
		return 1
	}
	for i := ragel.ReferenceFold; i < ragel.ReferencePercent; i++ {
		if k := o.form(&z.Alternatives[i], i >= ragel.ReferenceUnit); k != 0 {
			return k
		}
	}
	if z.Start&(vecplan.AddressPlain|vecplan.AddressSecure|vecplan.AddressRelative) != 0 && z.Framing != 0 {
		return 1
	}
	if z.Start&vecplan.AddressEncoded != 0 || !o.Carrier && z.Start&vecplan.AddressEncodedStandalone != 0 {
		if k := o.form(&z.Alternatives[ragel.ReferencePercent], true); k != 0 {
			return k
		}
		return o.form(&z.Alternatives[ragel.ReferencePercentTwice], true)
	}
	return 0
}

func (o Origin) children(z *ragel.ReferenceSections, v *Destination) {
	if z.ChildCount == 0 {
		return
	}
	if !z.RelativeChildren {
		if v.Facts.Scheme&vecplan.ReferenceWeb == 0 && !v.Facts.Relative {
			return
		}
		o.Host, o.Domain = z.HostHash, z.DomainHash
	}
	for i := 0; i < int(z.ChildCount) && i < len(z.Children); i++ {
		child := &z.Children[i]
		external := child.Prefix || child.BareDomain != 0 && child.BareDomain != o.Domain
		if !external {
			if child.IP.Valid && child.IP.Scope != ragel.IPScopePublic && child.IP.Scope != ragel.IPScopeNone {
				v.DelegatedInternalIP = true
				return
			}
			external = (child.Qualified || child.IP.Valid) && (!child.Relative || child.Count >= 2 || child.Changed) && !o.matches(child)
		}
		if external && !child.Excluded {
			v.DelegatedMatched = true
			return
		}
	}
}

// ProjectDestination takes only bounded values. In particular the parent
// origin is resolved after, and independently of, grammar execution.
func ProjectDestination(z *ragel.ReferenceSections, o Origin) (v Destination) {
	if z == nil {
		return
	}
	v.ReferencePoint = z.ReferencePoint
	v.ViewLen, v.TailLen, v.TailFirstByte = z.ViewLen, z.TailLen, z.TailFirst
	v.HostHash, v.DomainHash = z.HostHash, z.DomainHash
	v.HostSuffixBits = z.HostClasses & 7
	v.HostIsLocalDomain = z.HostClasses&8 != 0
	v.HasExplicitPort, v.HasBracketHost = z.Port, z.Bracket
	v.HasHexIPv4Label = z.HexLabel
	v.UserHasColon = z.UserColon
	v.UserHasInternalIP = z.UserScopes&(1<<ragel.IPScopeLoopback|1<<ragel.IPScopePrivate|1<<ragel.IPScopeMetadata) != 0
	v.PathStartsV1 = z.Path&1 != 0
	v.PathPrefixHits = [2]uint64{z.Terms[0] & 3, z.Terms[1]}
	v.HasSocketPath = z.Direct != 0 && z.Facts.Direct >= 0 && z.ViewLen-z.Facts.Direct >= 10 && z.Terms[0]&4 != 0
	v.PathFirstSegHits = z.Segment
	v.StartsHTTP = z.Start&vecplan.AddressPlain != 0
	v.StartsHTTPS = z.Start&vecplan.AddressSecure != 0
	v.RootStartsHTTP = z.Assignment&vecplan.AddressPlain != 0
	v.RootStartsHTTPS = z.Assignment&vecplan.AddressSecure != 0
	v.HeaderSplitMatched = z.Repeated
	v.WrapperMatched = z.ViewLen >= 8 && z.Start&vecplan.AddressWrapper != 0 || z.ViewLen >= 14 && (z.Paired || z.Attribute)
	v.FragmentHasHostSuffix = z.FragmentDomain != 0 && z.FragmentDomain != z.DomainHash
	v.QueryHasHostSuffix = z.QueryDomain != 0 && z.QueryDomain != z.DomainHash
	v.TailDoubleSlashHost = z.DoubleDomain != 0 && z.DoubleDomain != z.DomainHash
	v.TailAtHost = z.AtDomain
	v.RefFormKind = o.alternate(z)
	o.children(z, &v)
	return
}
