//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
)

// A pair of statement delimiters can account for a literal percent
// sign. Only the typed declaration can own the marks. Do not admit
// the field into any general recovery or change the decoding mode.
func (w *HTTPRegionWorkspace) observeLiteralInterpolation(index int, f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats, out ragel.RegionOutput, x *morpheme.Workspace) bool {
	c := &w.context
	width := out.Width()
	if c.evidence.Kind != 0 || w.budget.fold.original != nil || m.markdown || m.plainText ||
		!declaredRecord(f, m, st) || !wholeScalarFieldMeta(width, f, m, st) || !interpolationShape(st) {
		return false
	}
	if m.container == httpJSON {
		if st.URLEncBytes != 0 || st.Freq['%'] != 2 {
			return false
		}
	} else if f.loc != LocQuery && m.container != httpForm || m.invalidEscapes != 0 || !m.residual {
		return false
	}
	const assignment = 1<<'%' | 1<<'='
	if !(st.RawTrim.FirstByte == '{' && st.RawByteMask[0]&assignment == assignment ||
		st.HasDecoded && st.NormTrim.FirstByte == '{' && st.NormByteMask[0]&assignment == assignment) {
		return false
	}
	if x == nil {
		x = w.embed.islands.captureIslands(ragel.ProductsOf(out), fieldMode(f.loc, m.container), morpheme.FieldSelection{})
	}
	if x.Status.HasOverflow() {
		c.islandOverflow = true
		return true
	}
	if d := w.families.interpolationDecision(x); d.recover && d.percentLiteral && int(d.end) == width {
		w.families.accept(index, f.loc, d)
		w.keepRelation(index, f.loc, d)
	}
	return true
}

// A complete declarative template normally explains a positive request.
// Reconcile only a sole cue whose exact field also proves a dynamic
// def-use edge. Keep independent policy, reviews and all other fields.
func (w *HTTPRegionWorkspace) confirmTemplateBinding(r *HTTPFilterResult) {
	c := &w.context
	d, at := c.relationDecision, c.relationAlert
	if d.family != ClassSSTI || !d.recover || !d.contextual || !d.percentLiteral || !d.structural ||
		d.start != 0 || d.end == 0 || at.Source != HTTPAlertMorpheme || !r.BaseAlert || r.Alert || r.Incomplete || r.Review ||
		r.Resolution != HTTPResolvedTemplate || r.PolicyViolation != 0 || r.Signals != 0 || r.Evidence.Kind != 0 ||
		c.cues != 1 || c.conflict || c.structuralConflict || c.readHit || c.islandAlert.Source != "" ||
		c.islandOverflow || w.values.hardAnomaly || w.budget.unsupportedLine || r.Regions.CoverageIssues() != 0 ||
		uint(at.Index) >= uint(len(w.views.fields)) || at.Location != LocQuery && at.Location != LocBody {
		return
	}
	for i := range r.Regions.Fields {
		v := &r.Regions.Fields[i]
		if v.Index != at.Index || v.Location != at.Location || v.Identifier {
			continue
		}
		if v.Vector[DimHTTPParamRisk] < minHTTPValueRisk || v.Vector[DimHTTPParamComplete] == 0 ||
			v.Vector[DimHTTPParamRepeated] != 0 || v.Vector[DimHTTPParamContainerConflict] != 0 || v.Vector[DimHTTPParamIncomplete] != 0 ||
			v.Vector[DimPrimTemplateExpr] == 0 && v.Vector[Dim2xSubSSTIEngine] == 0 {
			return
		}
		w.views.fields[v.Index].keepIsland(d)
		r.Alert, r.Resolution, r.Attribution = true, 0, at
		return
	}
}

// Only a parameter explicitly carrying expressions or template source
// can supply the missing outer interpreter. A field name alone has no
// authority, and a free application never enters payload recovery.
func applicationInput(f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats) bool {
	switch f.name {
	case "expr", "expression", "formula", "template", "tpl":
	default:
		return false
	}
	if f.loc != LocQuery && m.container != httpForm && m.container != httpJSON ||
		m.plainText || m.markdown || m.copies != 0 || !declaredRecord(f, m, st) ||
		st.BytesTotal > maxProofBytes || st.HasFences {
		return false
	}
	const call = 1<<'.' | 1<<'(' | 1<<')'
	return st.RawByteMask[0]&call == call || st.HasDecoded && st.NormByteMask[0]&call == call
}

func (trace *familyTrace) applicationDecision(w *morpheme.Workspace) islandDecision {
	p, ok := w.CompleteMemberApplication()
	if !ok {
		return islandDecision{}
	}
	method, key, ok := p.AppliedMember()
	if !ok {
		return islandDecision{}
	}
	switch p.Form {
	case morpheme.PrefixedApplication:
		if !w.IdentifierIs(p.Head, "new") {
			return islandDecision{}
		}
		evaluate := !key.IsIdentifierLike() && (w.IdentifierIs(method, "evaluate") || w.IdentifierIs(method, "eval"))
		launch := (w.IdentifierIs(method, "exec") || w.IdentifierIs(method, "execute")) &&
			(w.IdentifierIs(key, "executable") || w.IdentifierIs(key, "command"))
		if !evaluate && !launch {
			return islandDecision{}
		}
	case morpheme.SequenceApplication:
		if !w.IdentifierIs(method, "execute") {
			return islandDecision{}
		}
	default:
		return islandDecision{}
	}
	return trace.projectInterpolation(p, false)
}
