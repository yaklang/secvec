package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

// The byte membership set does not establish a leading slash. Record
// the first committed segment separately, including for chunked paths.
type argumentPathAdmission struct {
	first      int
	hasSegment bool
}

func (a *argumentPathAdmission) observe(item ragel.PathSegment) {
	if !a.hasSegment {
		a.first, a.hasSegment = item.Start, true
	}
}
func (a argumentPathAdmission) pathAdmitted(f ragel.PathFacts, width int, status ragel.GrammarStatus) bool {
	if status != 0 || width < 1 || width > 512 || f.Bytes != width || f.Seen&(1<<vecplan.PathDoubleSlash) != 0 {
		return false
	}
	if a.hasSegment && a.first != 1 || !a.hasSegment && width != 1 {
		return false
	}
	const letters uint64 = ((1<<26)-1)<<1 | ((1<<26)-1)<<33
	const low uint64 = 1<<'/' | 1<<'-' | ((1<<10)-1)<<'0'
	return f.Mask[0]&^low == 0 && f.Mask[1]&^(letters|1<<('_'-64)) == 0 && f.Mask[2]|f.Mask[3] == 0 && f.Mask[0]&(1<<'/') != 0
}

const argumentPathDecodeLimit = 1024

var argumentPathDecoder = ragel.CompilePercentPlan(ragel.PercentOptions{})

// Bind both views of the whole-path AC to the same producer. This
// subscriber is for independent path columns. Do not attach it to an
// already committed path or start a second read in a projector.
func declareArgumentPath(b *ragel.Builder) error {
	return b.ObservePercentMasks(argumentPathDecoder, argumentPathDecodeLimit, vecplan.WholePathMask())
}

type argumentPathTerms struct {
	raw, decoded           uint64
	rawKnown, decodedKnown bool
	length                 int
}

func (f argumentPathTerms) wantsPercent() bool {
	return f.rawKnown && f.raw&(1<<vecplan.PathWirePercent) != 0 && f.length <= argumentPathDecodeLimit
}
func (f argumentPathTerms) wirePathEvidence(line plans.StartLine) (httpWireAlertKind, bool) {
	// Line accepts an isolated row without CRLF. That missing separator
	// does not invalidate the already closed path column. All other incomplete
	// framing remains unknown and is handled by the envelope consumer.
	isolated := line.Status == ragel.Partial && line.HTTP1 && !line.Terminated
	if !f.rawKnown || line.Method == "" || line.Status != 0 && !isolated {
		return wireAlertNone, false
	}
	if f.raw&(1<<vecplan.PathWireAnomaly) != 0 {
		return wireAlertSmuggling, true
	}
	if f.raw&(1<<vecplan.PathPrivilege) != 0 || f.decodedKnown && f.decoded&(1<<vecplan.PathPrivilege) != 0 {
		return wireAlertHPP, true
	}
	return wireAlertNone, !f.wantsPercent() || f.decodedKnown
}

// HTTPRouteProjection consumes committed path events in order. The zero
// value starts a new route. Segment coordinates are relative to the path,
// so the owner can rebase to a request without searching for the value.
type HTTPRouteProjection struct {
	Depth, Dynamic             int
	Fields, FieldBytes         int
	LeafWidth, LeafField       int
	last, ordinal, width       int
	grouped, finished, invalid bool
}

// HTTPRoutePart either references a literal component or names its dynamic
// replacement. A grouped URI owns the remaining path as a single operand.
// Literal case folding is a rendering request, not permission to reclassify.
type HTTPRoutePart struct {
	Span        HTTPFieldSpan
	Index       int
	Replacement string
	Fold, Field bool
}

func (p *HTTPRouteProjection) Commit(e ragel.PathSegment, size int, screen bool) (part HTTPRoutePart, emit bool) {
	// After the first component each physical separator advances the
	// ordinal, including empty interior positions. A skipped segment has
	// at least one non-separator byte and cannot satisfy this relation.
	if p.invalid || p.finished || e.Start < 0 || e.End <= e.Start || e.End > size ||
		e.Terminated != (e.End < size) || e.More && !e.Terminated ||
		p.last == 0 && e.Index != 0 ||
		p.last != 0 && (p.width != size || e.Start <= p.last || e.Index <= p.ordinal || e.Index-p.ordinal != e.Start-p.last) {
		p.invalid = true
		return
	}
	p.last, p.ordinal, p.width = e.End, e.Index, size
	p.finished = !e.More
	if !e.Terminated {
		p.LeafWidth = e.End - e.Start
	}
	if p.grouped {
		return
	}
	part = projectPathPart(e, size, screen)
	if e.Has(vecplan.PathEmbedded) {
		p.grouped = true
	}
	p.Depth++
	if part.Replacement != "" {
		p.Dynamic++
	}

	if part.Field {
		p.Fields++
		p.FieldBytes += part.Span.End - part.Span.Start
		if !e.Terminated {
			p.LeafField = p.Fields
		}
	}
	return part, true
}

// Complete requires both the physical input boundary and the final
// segment. A claimed final component cannot precede an unfinished cursor.
func (p HTTPRouteProjection) Complete(f ragel.PathFacts, size int) bool {
	if p.invalid || size < 0 || f.Bytes != size {
		return false
	}
	if p.last != 0 {
		return p.finished && p.width == size
	}
	// A root or all-separator path legitimately emits no component.
	if size == 0 {
		return f.Mask == [4]uint64{}
	}
	return f.Mask == [4]uint64{1 << '/'}
}

// projectPathPart is shared by the segment subscriber and route summary.
// The subscriber already knows the full width of a grouped operand.
func projectPathPart(e ragel.PathSegment, size int, screen bool) (part HTTPRoutePart) {
	part.Index = e.Index
	part.Span = HTTPFieldSpan{Start: e.Start, End: e.End}
	n := e.End - e.Start
	switch {
	case e.Has(vecplan.PathEmbedded):
		part.Replacement = "{suspect}"
		part.Span.End = size
	case e.UUID:
		part.Replacement = "{uuid}"
	case e.Tags&plans.PathNonDigit == 0:
		part.Replacement = "{int}"
	case n >= 16 && e.Tags&plans.PathNonHex == 0:
		part.Replacement = "{hex}"
	case e.Tags&plans.PathSpecial != 0 || e.Classes&vecplan.PathParent != 0 ||
		n >= 4 && e.Classes&(vecplan.PathIPv6Left|vecplan.PathIPv6Right) == vecplan.PathIPv6Left|vecplan.PathIPv6Right && e.Tags&plans.PathColon != 0:
		part.Replacement = "{suspect}"
	default:
		part.Fold = e.Tags&plans.PathNeedsFold != 0
	}
	part.Field = part.Replacement != "" || screen && e.Count >= 2
	return
}
