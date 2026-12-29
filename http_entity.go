package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

type entityProjection struct {
	httpMedia
	selected plans.BodyFacts
}

func (v entityProjection) active(id ragel.FactID) bool {
	yes, known := v.selected.Get(id)
	return known && yes
}

func projectEntity(plan *plans.Direction, head *plans.Head, m httpMedia) entityProjection {
	if head != nil && head.Framing != plans.Undecided && head.Media.Status == 0 && head.Media.Classes == ragel.Class(m) {
		return entityProjection{m, head.Body}
	}
	// Legacy captures can supply a separate or normalized view. It can
	// request additional inspection even on conflicting declarations.
	// The original ambiguity is left intact for framing policy.
	return entityProjection{m, plan.ProjectBody(ragel.Class(m))}
}
