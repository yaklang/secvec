package secvec

import "github.com/yaklang/minirehs/ragel"

// The original white-box fixtures also exercise mismatched widths.
// Restrict their input to that scalar before entering the shared decision.
func locateOperand(e *payloadRulesEngine, sc *ragel.Scratch, b []byte, active uint64) labelPlacement {
	return operandPosition(&e.flags, &e.ids, &sc.Stats, sc.Actions(), sc.Coordinates(), len(b), active)
}
