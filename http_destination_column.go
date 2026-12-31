//go:build minirehs_regions

package secvec

import (
	"net/netip"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// Point facts are relative to one complete interpretation. No origin,
// role or trust is inferred from the path or from a sibling's key.
type columnDestination struct {
	service, resource          bool
	name                       ragel.AtomKey
	track                      ragel.TrackKind
	multiple                   bool
	ambiguous, local, metadata bool
}

func destinationColumn(out ragel.FlowOutput) (d columnDestination) {
	v, ok := out.Resolved(vecplan.DestinationSyntax())
	if !ok {
		return d
	}
	f, a := &v.Syntax, &v.Endpoint
	if f.Status != 0 || a.Invalid || f.Dirty || f.Start < 0 || f.End > v.Width || f.End <= f.Start || f.Space || f.LeadingDot || f.PathSpace {
		return d
	}
	if !f.Relative && f.Scheme == 0 {
		return d
	}
	h := &f.Host
	var ip netip.Addr
	if a.V4 {
		ip = netip.AddrFrom4([4]byte(a.Address[12:]))
	} else if a.V6 {
		ip = netip.AddrFrom16(a.Address).Unmap()
	}
	if !ip.IsValid() && (h.Bracketed || h.Colon >= 0 && (!h.DecimalPort || h.PaddedPort)) {
		return d
	}
	domain := h.Qualified && !h.Rooted && (h.AlphaFinal && h.NameEnd-h.Last >= 2 || h.Final&vecplan.DomainACE != 0)
	internal := h.Final&vecplan.DomainPrivate != 0
	if !domain && !internal && !ip.IsValid() {
		return d
	}
	d.name = v.Name
	if facts, _ := out.FactsPtr(); facts != nil {
		column := &facts.Raw
		if v.View != ragel.RawView {
			column = &facts.Derived
		}
		// Only the literal, complete presentation can establish a passive
		// resource. Folding may create separators that were never sent.
		d.resource = f.Relative && f.Count == 2 && f.Start == 2 && f.At < 0 && !f.Changed && !f.Encoded && !f.Gapped &&
			!f.DirectDirty && f.End-f.Start >= 4 && f.End-f.Start <= 253 && h.Colon < 0 && domain && h.AlphaFinal && !internal && !ip.IsValid() &&
			v.Width >= 8 && v.Width <= 1024 && column.Status == 0 && column.Mask[2]|column.Mask[3] == 0 && column.Mask[1]>>63 == 0 &&
			!httpValueIntersects(column.Mask, unsafeURLBytes) && f.Tail.Backslash < 0 && f.Tail.Query < 0 && f.Tail.Fragment < 0 &&
			!f.Components.DotSegment && f.Components.Terms[0] == 0 && f.Components.Escapes == 0
	}
	d.multiple = f.Relative && f.Count >= 3
	// A credential and service port in a single direct authority can
	// explain both a URL score and a newly decoded separator. Neither
	// proves a second destination. Keep the cue for contextual review.
	d.service = domain && !ip.IsValid() && f.Scheme&vecplan.ReferenceWeb != 0 && f.Begin == 0 &&
		!f.Relative && f.Count == 2 && !f.Gapped && !f.Changed && !f.Encoded &&
		f.Start == f.Direct && f.End == f.Limit && f.At > f.Start && f.At == f.DirectAt &&
		f.At == f.NextAt(f.Start) && f.End-f.Start <= 512 && a.Port != 0 &&
		f.User.Colon > 0 && f.User.Colon == f.User.LastColon && f.User.Colon+1 < f.At-f.Start &&
		f.User.Labels == 1 && f.User.LDHName &&
		!a.Alternate && !h.PaddedPort && f.Tail.Query < 0 && f.Tail.Fragment < 0 && f.Tail.Backslash < 0
	d.track = ragel.TrackRaw
	if v.View != ragel.RawView {
		d.track = ragel.TrackDecoded
	}
	if f.Count >= 2 && (f.Relative || f.Scheme&vecplan.ReferenceWeb != 0) {
		d.ambiguous = f.Relative || f.At >= f.Start || f.Count != 2 || f.Changed || f.Gapped
	}
	if !f.Relative && f.Count >= 2 && f.Scheme&(vecplan.ReferenceWeb|vecplan.ReferenceService|vecplan.ReferenceTransfer|vecplan.ReferenceCommand) != 0 {
		scope := classifyAddrScope(ip)
		// A private naming suffix does not establish an address. It may be
		// ordinary service configuration. Only a numerical address can
		// independently establish the scope here.
		d.local = scope == ipScopeLoopback || scope == ipScopePrivate
		d.metadata = scope == ipScopeMetadata
	}
	return d
}

func (d columnDestination) bind(k httpKeyFacts, idx int, loc ParamLocation) (e HTTPBehaviorEvidence) {
	if (loc != LocQuery && loc != LocBody) || k.has(useMetadata) || k.has(usePassive) && !k.has(useURL|useFetch|useRoute) {
		return e
	}
	var kind HTTPBehavior
	switch {
	case (d.local || d.metadata) && k.has(useURL|useFetch):
		kind = HTTPBehaviorSSRF
	case d.ambiguous && k.has(useRoute|useNavigation):
		kind = HTTPBehaviorOpenRedirect
	default:
		return e
	}
	return HTTPBehaviorEvidence{Kind: kind, Index: idx, Location: loc, Track: d.track}
}

// authorityCandidates defers the field-to-origin relation until all
// headers have committed. The first candidate and the first distinct
// name suffice: at least one differs from any single committed origin.
// Never treat equal fingerprints as a positive identity proof.
type authorityCandidates struct {
	names  [2]ragel.AtomKey
	points [2]HTTPBehaviorEvidence
}

func (a *authorityCandidates) offer(d columnDestination, k httpKeyFacts, idx int, loc ParamLocation) {
	if a.points[1].Kind != 0 || !d.name.Present() {
		return
	}
	e := d.bind(k, idx, loc)
	if e.Kind == 0 {
		return
	}
	i := 0
	if a.names[0].Present() {
		if !a.names[0].Different(d.name) {
			return
		}
		i = 1
	}
	a.names[i], a.points[i] = d.name, e
}

func (a *authorityCandidates) resolve(p *httpProtocolFacts) HTTPBehaviorEvidence {
	host := &p.claims.host
	if !host.Name.Present() {
		host = &p.claims.target
	}
	if !host.Name.Present() || host.Ambiguous || host.Status != 0 || p.trust&HTTPTrustHostAuthorityConflict != 0 {
		return HTTPBehaviorEvidence{}
	}
	for i, name := range a.names {
		if name.Present() && name.Different(host.Name) {
			return a.points[i]
		}
	}
	return HTTPBehaviorEvidence{}
}
