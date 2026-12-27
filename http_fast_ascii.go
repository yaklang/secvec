//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// disableExtendedFastScalar is toggled by differential tests against RegionScanner.
var disableExtendedFastScalar bool

// The policies share the same field and raw spelling. Admission remains
// conditional on the caller's independent field, decoder and risk checks.
type urlQueryPolicy uint8

const (
	urlLiteral urlQueryPolicy = iota
	urlQueryEscapes
	urlQuerySpaces
)

func (r *referenceField) publicHTTP(view []byte, m *[4]uint64, policy urlQueryPolicy) bool {
	const bad0 = (uint64(1) << 32) - 1 | 1<<'"' | 1<<'\'' | 1<<'$' | 1<<'<' | 1<<'>'
	const bad1 = 1<<('@'&63) | 1<<('['&63) | 1<<('\\'&63) | 1<<(']'&63) |
		1<<(96&63) | 1<<('{'&63) | 1<<('|'&63) | 1<<('}'&63) | uint64(1)<<63
	if len(view) < 11 || len(view) > 4096 || m[0]&bad0|m[1]&bad1|m[2]|m[3] != 0 {
		return false
	}
	pct, space := maskHas(m, '%'), maskHas(m, ' ')
	if pct && policy < urlQueryEscapes || space && policy < urlQuerySpaces || (pct || space) && len(view) < 14 {
		return false
	}
	if r != nil {
		return acceptsPublicReference(r.read(view), view, pct, space)
	}
	// Nested cookie assignments are separate fields, not the parent's
	// raw or normalized view.
	f := destinationSyntax.Read(view)
	return acceptsPublicReference(&f, view, pct, space)
}

func acceptsPublicReference(f *ragel.ReferenceFacts, view []byte, pct, space bool) bool {
	p := &f.Components
	if !p.Active || f.Status != 0 || f.Direct != f.Start || f.At >= 0 || f.Limit != f.End ||
		p.Terms[0] != 0 || p.Escapes != 0 || p.HeadPercent || p.HeadSpace {
		return false
	}
	h := &f.Host
	// This policy constrains the port's spelling. Numeric range and
	// per-label length checks belong to the independent destination role.
	if h.NameEnd < 4 || h.NameEnd > 128 || !h.LDHName || h.Rooted || h.Labels < 2 ||
		!h.AlphaFinal || h.NameEnd-h.Last < 2 || h.Colon >= 0 && !h.PortDigits {
		return false
	}
	if h.Final&domainPrivate != 0 ||
		h.Labels >= 3 && (h.Penultimate&domainServiceIO != 0 && h.Final&domainIO != 0 ||
			h.Penultimate&domainServiceME != 0 && h.Final&domainME != 0) ||
		h.Labels == 2 && h.Penultimate&domainMetadata != 0 && h.Final&domainGoog != 0 {
		return false
	}
	end := len(view)
	if pct || space {
		if f.Tail.Query < 0 || space && f.Tail.Terms[0]&2 != 0 {
			return false
		}
		end = f.End + f.Tail.Query
	}
	if end < 11 || view[end-1] == '?' || view[end-1] == '.' {
		return false
	}
	// On a query-only extension, inspect the prefix before the first
	// question mark. For literal values keep the original slash scope.
	return p.Slash < 0 || p.Slash >= end || !p.DotSegment && p.Extension&fieldplan.ExtExec == 0
}
