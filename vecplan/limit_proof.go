//go:build minirehs_regions

package vecplan

import "github.com/yaklang/minirehs/ragel"

// ExpressionLimits shares one bounded proof with the field's selected
// transports. Smaller fields already satisfy the direct length bound.
func ExpressionLimits(spec ragel.SymbolFoldSpec, rawRoles, formRoles, stringRoles uint64, form *ragel.PercentPlan) *ragel.SymbolFold {
	spec.RawRoles, spec.PercentRoles, spec.EscapedRoles = rawRoles, formRoles, stringRoles
	spec.MinBytes, spec.Percent = 16, form
	p, err := ragel.CompileSymbolFold(spec)
	if err != nil {
		panic(err)
	}
	return p
}
