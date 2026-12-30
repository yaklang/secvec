//go:build minirehs_regions

package secvec

const (
	eventKeyQuote = labelInvalid + 1 + iota
	eventKeyName
	eventCloseKey
	eventColon
	eventValue
	eventLabel
	eventAfterLabel
	eventAssignment
	eventCloseValue
	eventMore
	eventNextItem
	eventDone
)

// Confirm only a low-confidence request with no independent local vote.
// The value vector and the model cuts remain unchanged.
func (f *HTTPFilter) checkEventLabel(s *httpValueSlot, field *HTTPRegion, out *HTTPFilterResult) bool {
	role := field.Vector.Role()
	if (role != HTTPRoleDocument && role != HTTPRoleMetadata) || field.Vector[DimHTTPParamRepeated] != 0 || field.Vector[DimHTTPParamComplete] == 0 {
		return false
	}
	hit, _, n := f.decision.test(s.vector[:], &f.decision)
	out.ScoredValues++
	out.ValueTrees += n
	return !hit
}
