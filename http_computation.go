//go:build minirehs_regions

package secvec

// Score the original local evidence without treating its deterministic
// confirmation coordinate as independent support. Never alter a stored
// vector, the legacy request model or an unrelated field.
func (f *HTTPFilter) checkComputation(s *httpValueSlot, r *HTTPFilterResult) bool {
	if s.sqlEvidence || s.canary || s.bare || s.obfuscated || s.template || s.eventAttr || s.placement != noPlacement || s.vector[DimValueMixed] != 0 {
		return false
	}
	v := s.vector
	v[Dim2xMultiPrimConfirm] = 0
	keep, _, n := f.decision.testField(v[:], &f.decision, s, nil)
	r.ScoredValues++
	r.ValueTrees += n
	return !keep
}
