//go:build minirehs_regions

package secvec

// confirmService only reconciles an unresolved, positive request with
// one eligible review field. Keep every model decision and every review
// protected by coverage, conflicts, additional cues or missing evidence.
// A non-default endpoint can be legitimate. Never infer actual access.
func (w *HTTPRegionWorkspace) confirmService(r *HTTPDetection, field int) {
	if !r.BaseAlert || !r.Review || r.Alert || r.Incomplete || r.Regions.CoverageIssues() != 0 ||
		r.Resolution != 0 || r.Signals != 0 || r.PolicyViolation != 0 || w.budget.unsupportedLine ||
		r.Regions.Stats.Smuggling != 0 || r.Regions.Stats.TrustHeaders != 0 || r.Regions.Stats.GhostBits != 0 ||
		uint(field) >= uint(len(r.Regions.Fields)) {
		return
	}
	v := &r.Regions.Fields[field]
	if v.Identifier || (v.Location != LocQuery && v.Location != LocBody) || uint(v.Index) >= uint(len(w.views.fields)) {
		return
	}
	role := v.Vector.Role()
	if role == HTTPRoleCredential || role == HTTPRoleToken || role == HTTPRoleMetadata || role == HTTPRoleDocument || v.Vector[DimHTTPParamRepeated] != 0 {
		return
	}
	m := &w.views.fields[v.Index]
	if !m.island.service || !m.island.explanation || m.island.family() != ClassSSRF || !m.semanticValue() ||
		v.Vector[DimPrimSSRFNetScheme] <= 0 {
		return
	}
	m.island.explanation = false
	r.Alert, r.Review, r.Outcome = true, false, HTTPReviewAlerted
	r.Attribution = HTTPAttribution{Source: HTTPAlertMorpheme, Index: v.Index, Location: v.Location}
}
