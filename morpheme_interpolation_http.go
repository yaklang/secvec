//go:build minirehs_regions

package secvec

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
		w.views.coldDirty = true
		w.views.fields[v.Index].keepIsland(d)
		r.Alert, r.Resolution, r.Attribution = true, 0, at
		return
	}
}
