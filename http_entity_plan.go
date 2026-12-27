package secvec

import "github.com/yaklang/minirehs/ragel"

// Media spellings and entity activation are distinct. Request and
// response may use the same word in different projections.
const (
	entityJSON ragel.FactID = iota + 1
	entityRPC
	entityMultipart
	entityGraphQL
	entityContainer
	entityForm
	entityHTML
	entityDump
)

func entityRules(response bool) []ragel.Production {
	has := func(flags httpMedia) ragel.Condition { return ragel.HasMedia(ragel.Class(flags)) }
	if response {
		return []ragel.Production{
			ragel.When(entityHTML, has(ctRawHTML)),
			ragel.When(entityJSON, ragel.AllOf(has(ctRawJSON), ragel.Not(ragel.Ref(entityHTML)))),
			ragel.When(entityDump, has(ctRawDump)),
		}
	}
	return []ragel.Production{
		ragel.When(entityJSON, has(ctRawJSON)),
		ragel.When(entityRPC, has(ctRawRPC)),
		ragel.When(entityMultipart, has(ctMultipartBody)),
		ragel.When(entityGraphQL, ragel.AllOf(has(ctRawGraphQL), ragel.Not(ragel.Ref(entityJSON)))),
		ragel.When(entityContainer, has(ctJSON|ctLines)),
		ragel.When(entityForm, has(ctRawForm)),
	}
}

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
