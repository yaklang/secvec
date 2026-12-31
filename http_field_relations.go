//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// A relation is committed for one scalar and one interpretation. No input,
// mutable action state or borrowed coordinate map survives publication.
type fieldRelation struct {
	kind  HTTPBehavior
	track ragel.TrackKind
	basis HTTPBehaviorBasis
}

func (r fieldRelation) admissible(v *PVec2x, field *FieldResult) bool {
	return v != nil && field.State == FieldReady && !field.Identity.Discontinuous &&
		v[Dim2xSuppressSourceCode] == 0 && v[Dim2xSuppressMinifiedJS] == 0 && v[Dim2xSuppressArticleHTML] == 0
}

func relateActions(x ragel.FlowActions, view ragel.GrammarView, role ragel.FlowPart) fieldRelation {
	switch role {
	case plans.FlowFormValue, plans.FlowQueryValue, plans.FlowCookieValue, plans.FlowJSONString, plans.FlowHeaderValue, plans.FlowTarget, plans.FlowPartData:
	default:
		return fieldRelation{}
	}
	if x.Status() != 0 {
		return fieldRelation{}
	}
	st := x.Statistics()
	if st.BytesTotal <= 0 || st.BytesTotal > 2048 || st.HasFences || st.NullBytes != 0 {
		return fieldRelation{}
	}
	_, p := declaredPayload()
	a := x.Results()
	var candidate fieldRelation
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if !a.Available(tr) || a.FenceTransitions(tr) != 0 {
			continue
		}
		fl := &p.flags
		if a.Flag(tr, fl.leadingCode) || a.Flag(tr, fl.leadingComment) {
			continue
		}
		track := tr
		if view != ragel.RawView {
			track = ragel.TrackDecoded
		}
		result := func(k HTTPBehavior, b HTTPBehaviorBasis) fieldRelation {
			if track == ragel.TrackDecoded && (st.QueryPlusDecoded || role == plans.FlowCookieValue) {
				b = HTTPBasisUnknown
			}
			return fieldRelation{k, track, b}
		}
		mask := st.RawByteMask
		if tr == ragel.TrackDecoded {
			mask = st.NormByteMask
		}
		has := func(c byte) bool { return mask[c>>6]&(uint64(1)<<(c&63)) != 0 }
		// The transition belongs to one physical application operand.
		// A physical header line already has its own framing semantics.
		if a.Flag(tr, fl.headerTransition) && role != plans.FlowHeaderValue && role != plans.FlowTarget {
			return result(HTTPBehaviorHeaderBoundary, HTTPBasisUnknown)
		}
		if role == plans.FlowPartData {
			continue
		}
		id := &p.ids
		hits := a.Chain(tr, id.cmdShellExec).Unfenced
		if hits > 0 && (has('|') || has('&') || has(';')) {
			if hits >= 2 && a.Flag(tr, fl.pipeCommand) && has('|') && has(39) && has('"') || a.Chain(tr, id.cmdSubshell).Unfenced != 0 && has(96) ||
				a.Flag(tr, fl.shellDelay) && (hits >= 2 || role == plans.FlowTarget && track == ragel.TrackDecoded && !st.QueryPlusDecoded) {
				return result(HTTPBehaviorCommand, HTTPBasisPipeline)
			}
		}
		if a.Flag(tr, fl.computedOutput) {
			return result(HTTPBehaviorCommand, HTTPBasisUnknown)
		}
		if role == plans.FlowTarget && a.Flag(tr, fl.pathDelay) {
			return result(HTTPBehaviorCommand, HTTPBasisUnknown)
		}
		if has('<') && has('>') && (has(39) || has('"')) && a.Flag(tr, fl.xxeActive) && a.Flag(tr, fl.urlAuthCue) && (has('!') || has(':')) {
			return result(HTTPBehaviorExternalEntity, HTTPBasisEntityReference)
		}
		if role == plans.FlowHeaderValue {
			continue
		}
		if !a.Flag(tr, fl.standaloneSQL) && !a.Flag(tr, fl.leadingMarkup) {
			if (role == plans.FlowQueryValue || role == plans.FlowFormValue) && a.Flag(tr, p.regs.bound.Projection) && has('+') {
				return result(HTTPBehaviorSQL, HTTPBasisUnknown)
			}
			if a.Flag(tr, fl.boundComparison) || (has(39) || has('"')) && !has(10) && !has(13) && a.Flag(tr, fl.quotedComparison) && a.Chain(tr, id.sqlSelectFrom).Unfenced == 0 || has('+') && a.Flag(tr, fl.pathProjection) {
				return result(HTTPBehaviorSQL, HTTPBasisPredicate)
			}
		}
		if role == plans.FlowTarget {
			continue
		}
		if a.Flag(tr, fl.boundListing) {
			return result(HTTPBehaviorCommand, HTTPBasisUnknown)
		}
		if a.Flag(tr, fl.numericPredicate) || a.Flag(tr, fl.numericOrdinals) || a.Flag(tr, fl.scalarSubquery) || a.Flag(tr, fl.sqlFragment) {
			candidate = result(HTTPBehaviorSQL, HTTPBasisUnknown)
		}
		if has('<') && has('>') && a.Flag(tr, fl.inlineTagOnEvent) && a.Flag(tr, p.regs.bound.Handler) {
			return result(HTTPBehaviorActiveMarkup, HTTPBasisMarkupCall)
		}
		if p.regs.links.Group(a, tr, id.xssPseudoProto) && !p.regs.links.Constant(a, tr) {
			return result(HTTPBehaviorActiveMarkup, HTTPBasisUnknown)
		}
		if a.Register(tr, p.regs.attributeEnd) > a.Register(tr, p.regs.attributeStart) && has('=') && has(':') && (has('(') || has('.')) {
			return result(HTTPBehaviorActiveMarkup, HTTPBasisMarkupCall)
		}
		if st.BytesTotal <= 512 && has(96) && has(39) && has('"') && has('$') && (has('%') || has(92)) && has('{') && !has('}') && a.Flag(tr, fl.unclosedDoubleBrace) {
			return result(HTTPBehaviorTemplateProbe, HTTPBasisUnknown)
		}
	}
	return candidate
}
