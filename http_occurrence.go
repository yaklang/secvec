package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// completeOccurrence is a proof about one independent action stream.
// It does not repair a decoder, a truncated extent or a partial syntax tree.
func completeOccurrence(f *ragel.FieldFacts, id ragel.FlowIdentity, s ragel.ActionSpelling) bool {
	if id.Part != plans.FlowQueryValue && id.Part != plans.FlowFormValue {
		return false
	}
	const stack = ragel.Overflow | ragel.Truncated
	const allowed = stack | ragel.Recovered | ragel.Invalid
	return id.Boundary == 0 && !id.Discontinuous && f.Raw.Bytes > 0 && f.RawEnd-f.RawStart == f.Raw.Bytes &&
		!s.Sampled && !s.Reduced && s.SourceWidth == f.Raw.Bytes && s.Width == f.Raw.Bytes &&
		f.Status&^allowed == 0 && f.Raw.Status&^allowed == 0 && f.Raw.Expr.Status&stack == stack &&
		f.Derived.Transform == 0
}
