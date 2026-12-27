package secvec

import "github.com/yaklang/minirehs/ragel"

type entityProjection struct {
	httpMedia
	selected ragel.HTTPBodyFacts
}

func (v entityProjection) active(id ragel.FactID) bool {
	yes, known := v.selected.Get(id)
	return known && yes
}

func projectEntity(plan *ragel.HTTPPlan, head *ragel.HTTPHead, m httpMedia) entityProjection {
	if head != nil && head.Framing != ragel.HTTPUndecided && head.Media.Status == 0 && head.Media.Classes == ragel.Class(m) {
		return entityProjection{m, head.Body}
	}
	// Legacy captures can supply a separate or normalized view. It can
	// request additional inspection even on conflicting declarations.
	// The original ambiguity is left intact for framing policy.
	return entityProjection{m, plan.ProjectBody(ragel.Class(m))}
}
