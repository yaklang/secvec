//go:build minirehs_regions

package projector

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// TagMarkupFacts summarizes the caller-declared element and attribute roles.
type TagMarkupFacts struct {
	BalancedXML       bool
	ClosedHTMLDoc     bool
	ClosedHTMLForm    bool
	ClosedSchemaJSON  bool
	ClosedComponent   bool
	ActiveRegionStart int
	ActiveRegionLen   int
	HasEventAttr      bool
	HasJSXEventAttr   bool
	JSXEventCount     uint8
	HasJSXCallNoArrow bool
	HasPlainClassAttr bool
	HasBodyTagAttr    bool
	HasTemplateBind   bool
	HasUnsafeAttrVal  bool
	HasFlaggedTag     bool
	HasDisallowedDoc  bool
	InlineStyleBits   uint64
}

// Markup is a pure reduction over a detached result. Offsets exposed to
// the existing consumer are relative to the first non-blank byte.
func Markup(x ragel.ElementFacts) TagMarkupFacts {
	out := TagMarkupFacts{
		ActiveRegionStart: -1,
		HasEventAttr:      x.Signal, HasJSXEventAttr: x.BracedSignal, JSXEventCount: x.BracedCount,
		HasJSXCallNoArrow: x.CallWithoutArrow, HasPlainClassAttr: x.Label,
		HasBodyTagAttr: x.BodyAttributes, HasTemplateBind: x.Binding, HasUnsafeAttrVal: x.AttributeMatch,
		HasFlaggedTag: x.Marked, HasDisallowedDoc: x.DocumentMatch, InlineStyleBits: x.PairBits,
	}
	if x.From >= 0 {
		out.ActiveRegionStart = x.From - x.Start
		out.ActiveRegionLen = x.To - x.From
	}
	if x.Signal || x.Binding || x.AttributeMatch || x.Marked {
		return out
	}
	out.BalancedXML = x.Balanced && !x.DocumentMatch
	switch {
	case x.FirstSuppressed && x.Tail&vecplan.EdgeScriptClose != 0:
		out.ClosedSchemaJSON = x.ObjectBody && x.End-x.BodyEnd == len(vecplan.DataClose)
	case x.Head&(vecplan.EdgeDoctype|vecplan.EdgeHTML) != 0 && x.Tail&vecplan.EdgeHTMLClose != 0:
		out.ClosedHTMLDoc = true
	case x.Head&vecplan.EdgeForm != 0 && x.Tail&vecplan.EdgeFormClose != 0 && x.Found&vecplan.EdgeDoubleSlash == 0:
		out.ClosedHTMLForm = true
	case x.Head&vecplan.EdgeButton != 0 && x.Tail&vecplan.EdgeButtonClose != 0 || x.Head&vecplan.EdgeInput != 0 && x.Tail&vecplan.EdgeEmptyClose != 0:
		out.ClosedComponent = true
	}
	return out
}
