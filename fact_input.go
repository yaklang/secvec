package secvec

import "github.com/yaklang/minirehs/ragel"

// Raw input is handed only to the compiled terminal. Once a field has a
// FlowOutput, its existing results must be used directly instead.
func readTerminal(data []byte) terminal {
	if n := len(data); n == 0 || n > maxPendingScalar {
		return terminal{}
	}
	facts, ok := standaloneColumn().ProjectTerminal(ragel.FlowContent, data)
	if !ok {
		return terminal{}
	}
	return classifyTerminal(facts)
}
