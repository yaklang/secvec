//go:build minirehs_regions

package projector

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// AssignmentRelations keeps independent evidence separate. Exceeding the
// comparison horizon limits negative evidence without erasing observed pairs.
type AssignmentRelations struct {
	Framing, Ambiguous, Escaped, Excess bool
}

// AssignmentList projects one committed view. A failed or truncated observation
// supplies no conclusion about the field.
func AssignmentList(x ragel.KVListObservation) (AssignmentRelations, bool) {
	if x.Width < 5 || x.Status != 0 {
		return AssignmentRelations{}, false
	}
	v := x.Facts
	return AssignmentRelations{
		Framing:   v.RuleHits&vecplan.OverrideFraming != 0 || (v.DupIntDiffRoleMask|v.NegIntRoleMask)&vecplan.KeyContentLength != 0,
		Ambiguous: v.RuleHits&vecplan.AssignmentConflict != 0 || v.HasMixedSubscript || v.HasNormalizedKeyCollision || v.HasNestedSepInValue,
		Escaped:   v.FromEscaped, Excess: x.Excess,
	}, true
}
