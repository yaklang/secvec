package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// Raw input is handed only to the compiled terminal. Once a field has a
// FlowOutput, its existing results must be used directly instead.
func readTerminal(data []byte) terminal {
	if n := len(data); n == 0 || n > maxPendingScalar {
		return terminal{}
	}
	facts, ok := fieldplan.Standalone().ProjectTerminal(ragel.FlowContent, data)
	if !ok {
		return terminal{}
	}
	return classifyTerminal(facts)
}

// Standalone columns have no earlier transport traversal. Framed
// callers instead subscribe the existing reader to the same plan.
func readScalarColumn(data []byte) scalarColumn {
	f, _ := fieldplan.WideColumn().ProjectColumn(ragel.FlowContent, data)
	return scalarColumn{source: f}
}

// Query only the committed byte-class bitset.
func maskHas(m *[4]uint64, c byte) bool {
	return m[c>>6]&(uint64(1)<<(c&63)) != 0
}
