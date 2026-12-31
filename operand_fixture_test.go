package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// Compare a projected operand with the width of its actual delivery.
// A shorter spelling cannot borrow the complete parent's neighborhood.
func locateOperand(t testing.TB, a ragel.FlowActions, width int, active uint64) labelPlacement {
	t.Helper()
	plan, err := standaloneActions()
	if err != nil {
		t.Fatal(err)
	}
	return plan.operandPlacement(a, width, active)
}
