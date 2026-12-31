package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

// FieldSignals contains independent, scope-checked facts. A vector score,
// an arbitrary domain suffix or a keyword alone cannot supply these facts.
type FieldSignals struct {
	Page             ragel.ValueForms
	Record           ragel.LeadingFacts
	Syntax           ColumnSemantics
	reservedSpelling bool
	label            ragel.SeriesLabel
	Route            DeliveredRoute
	reference        uint32
	valueSpelling    ragel.SpellingFacts
	Key              PhysicalFieldKey
	Line             HeaderSeries
	PropertyTags     uint16
	Listing          bool
	ListingChanges   uint32
	Directory        bool
	DirectoryTrack   ragel.TrackKind
	Callback         bool
	CallbackTrack    ragel.TrackKind
}

func fieldSignals(out ragel.FlowOutput, part ragel.FlowPart) (s FieldSignals) {
	s.label = out.Label()
	if part == plans.FlowBody {
		s.Record = out.Leading()
	}
	s.Syntax = readColumnSyntax(out)
	if p, e := vecplan.PageColumns(); e == nil {
		s.Page = out.ValueForms(p)
	}
	switch part {
	case plans.FlowTarget, plans.FlowHeaderValue, plans.FlowAttributeName:
		s.Line = readHeaderSeries(out)
		s.PropertyTags = out.PropertyTags()
		if part != plans.FlowHeaderValue {
			return
		}
	case plans.FlowCookieValue, plans.FlowFormValue, plans.FlowQueryValue, plans.FlowJSONString, plans.FlowPartData, plans.FlowBody, plans.FlowOpaque:
	default:
		return
	}
	a, ok := out.Actions()
	if !ok || a.Status() != 0 {
		return
	}
	spelling := out.ActionSpelling()
	if spelling.Sampled || spelling.Reduced {
		return
	}
	if terms, known := a.Literals(ragel.TrackRaw).Mask(projectionDocumentTerms.LiteralMask); known {
		s.reservedSpelling = terms[0]&projectionReservedSpelling != 0
	}
	_, ids := declaredPayload()
	collect := func(a ragel.FlowActions, view ragel.GrammarView) {
		f := a.Results()
		for _, track := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded, ragel.TrackBase64} {
			if !f.Available(track) {
				continue
			}
			evidence := track
			if view != ragel.RawView && track == ragel.TrackRaw {
				evidence = ragel.TrackDecoded
			}
			if !s.Callback && f.Flag(track, ids.flags.callbackEndpoint) {
				s.Callback, s.CallbackTrack = true, evidence
			}
			// This flag represents a complete, bounded relation between
			// masked components, matching separators and a terminated leaf.
			if part != plans.FlowHeaderValue && !s.Directory && f.Flag(track, ids.flags.maskedSystemPath) {
				s.Directory, s.DirectoryTrack = true, evidence
			}
		}
	}
	if part != plans.FlowHeaderValue {
		s.Listing, s.ListingChanges = listingSignal(out, a, part)
	}
	if out.ActionView() != ragel.RawView {
		if raw, ok := out.OriginalActions(); ok {
			collect(raw, ragel.RawView)
		}
	}
	collect(a, out.ActionView())
	return
}
