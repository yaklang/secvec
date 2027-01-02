//go:build minirehs_regions

package vecplan

import "github.com/yaklang/minirehs/ragel"

// CookiePairShape subscribes only to the proofs used by telemetry and
// assignment consumers. A query inside a reference has its own boundaries.
func CookiePairShape(fields *ragel.FormPlan, ref *ragel.ReferencePlan, schemes uint64, rejectTags uint16, rejectNames ragel.Class) *ragel.PairShapePlan {
	prefix, err := ragel.CompileASCIIClassifier([]string{"(?i:https?://)"}, 32)
	if err != nil {
		panic(err)
	}
	plan, err := ragel.CompilePairShape(ragel.PairShapeSpec{
		Fields: fields, KeyLimit: 48, DistinctLimit: 48, Quote: '"',
		RejectTags: rejectTags, RejectClasses: rejectNames,
		Reference: ref, Prefix: prefix, Schemes: schemes, Separators: 2,
	})
	if err != nil {
		panic(err)
	}
	return plan
}
