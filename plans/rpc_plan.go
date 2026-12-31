package plans

import "github.com/yaklang/minirehs/ragel"

var rpcLengths = func() (out [2]*ragel.LengthPlan) {
	for i := range out {
		p, err := ragel.CompileLengthPlan(ragel.LengthSpec{Flagged: i != 0, KindBits: 3, MaxTag: 1<<29 - 1, MaxDepth: 16, MaxFields: 65536, Kinds: [16]ragel.LengthCode{
			ragel.UnsignedField, ragel.Fixed64Field, ragel.LengthBlock, ragel.OpenLengthScope, ragel.CloseLengthScope, ragel.Fixed32Field,
		}})
		if err != nil {
			panic(err)
		}
		out[i] = p
	}
	return
}()

// RPCMembers selects the envelope or the binary member sublanguage.
// Framing alone does not identify the contents of a length-delimited value.
func RPCMembers(f RPCFormat) *ragel.LengthPlan {
	if f&RPCFramed != 0 {
		return rpcLengths[1]
	}
	return rpcLengths[0]
}
