package plans

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// JSONOperand is the transaction model's raw token spelling. Escapes
// remain part of that input. Logical string fields use the independent
// JSON view declared by the text plan.
func JSONOperand(a *ragel.FlowActionPlan) (*ragel.TokenColumnPlan, error) {
	return ragel.CompileTokenColumn(ragel.TokenColumnSpec{Grammar: vecplan.View(ragel.PercentView), Actions: a, Role: JSONString, Alternate: JSONLiteral, Kind: FlowRequest, Part: ragel.FlowContent})
}
