//go:build minirehs_regions

package secvec

// confirmReviewedField only reconciles an unresolved, positive request with
// one eligible review field. Keep every model decision and every review
// protected by coverage, conflicts, additional cues or missing evidence.
// This is independent of the review forest and cannot infer a downstream effect.
func (w *HTTPRegionWorkspace) confirmReviewedField(r *HTTPDetection, field int) {
	w.confirmFieldEvidence(r, field, false)
}

// The serialization path is eligible only after accounting for every
// ranked cue. It never consumes a forest abstention on another field.
func (w *HTTPRegionWorkspace) confirmFieldEvidence(r *HTTPDetection, field int, serialized bool) {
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
	if !m.island.explanation || !m.semanticValue() {
		return
	}
	label := m.island.family()
	if (label == ClassDeserialization) != serialized {
		return
	}
	switch label {
	case ClassDeserialization:
		if !m.benignSerialized || !m.island.contextual || m.island.start != 0 || m.island.end == 0 ||
			r.Evidence.Kind != 0 || v.Vector[DimHTTPParamComplete] == 0 || v.Vector[DimHTTPParamContainerConflict] != 0 {
			return
		}
	case ClassSSRF:
		if !m.island.service || v.Vector[DimPrimSSRFNetScheme] <= 0 {
			return
		}
	case ClassProtoPollution:
		// A single path write must independently agree with the existing
		// field primitive. Never promote an unbound name or inferred path.
		if m.island.service || !m.island.contextual || m.island.end <= m.island.start ||
			v.Vector[Dim2xFormatProtoAnomaly] <= 0 || v.Vector[DimHTTPParamComplete] == 0 || v.Vector[DimHTTPParamContainerConflict] != 0 {
			return
		}
	default:
		return
	}
	m.island.explanation = false
	r.Alert, r.Review, r.Outcome = true, false, HTTPReviewAlerted
	r.Attribution = HTTPAttribution{Source: HTTPAlertMorpheme, Index: v.Index, Location: v.Location}
}
