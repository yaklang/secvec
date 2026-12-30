package plans

import (
	"errors"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

const (
	QueryAssignment ragel.Role = PartData + 1 + iota
	FormAssignment
)

const (
	FlowQueryAssignment ragel.FlowPart = FlowPartData + 1 + iota
	FlowFormAssignment
)

// Assignment couples one name and its value for the transaction model.
// Both wire formats use the model's space spelling here. Independent
// component grammars keep their own encoding and source coordinates.
func Assignment(kind ragel.FlowKind, actions *ragel.FlowActionPlan) (*ragel.FormJoinPlan, error) {
	if kind != FlowQuery && kind != FlowForm {
		return nil, errors.New("plans: unsupported assignment source")
	}
	grammar, err := vecplan.AssignmentSurface()
	if err != nil {
		return nil, err
	}
	s := ragel.FormJoinSpec{Grammar: grammar, Actions: actions, Kind: kind, Role: QueryAssignment, Part: FlowQueryAssignment,
		OnExact: true, OnContains: true, Substitutions: map[byte]byte{'+': ' '}}
	if kind == FlowForm {
		s.Role, s.Part = FormAssignment, FlowFormAssignment
	}
	return ragel.CompileFormJoin(s)
}

// Operand binds the model spelling after pair framing. The query
// grammar still reports literal pluses. The operand replaces only
// physical plus signs, never the result of decoding an escape.
func Operand(kind ragel.FlowKind, actions *ragel.FlowActionPlan) (*ragel.FormOperandPlan, error) {
	role := QueryValue
	switch kind {
	case FlowQuery:
	case FlowForm:
		role = FormValue
	default:
		return nil, errors.New("plans: unsupported operand source")
	}
	return ragel.CompileFormOperand(ragel.FormOperandSpec{Kind: kind, Role: role, Part: ragel.FlowContent, Actions: actions, Substitutions: map[byte]byte{'+': ' '}})
}

// CookieOperand selects the complete assignment for a reserved name
// and the physical value otherwise. No form-style plus translation is
// applied. The value grammar retains its independent percent view.
func CookieOperand(actions *ragel.FlowActionPlan) (*ragel.ListColumnPlan, error) {
	return ragel.CompileListColumn(ragel.ListColumnSpec{Kind: FlowCookie, Part: ragel.FlowContent, Role: CookieValue, Pair: vecplan.View(ragel.PercentView), Actions: actions})
}
