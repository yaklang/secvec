package secvec

import "github.com/yaklang/minirehs/ragel"

// A fact is passive. It cannot provide an alert, a rank, or a family
// without the rule's independent structure and field-role checks.
const (
	factPrototype = iota
)

var fieldLiterals = []ragel.LiteralBit{
	{Bit: factPrototype, Text: "__proto__"},
	{Bit: factPrototype, Text: "prototype"},
	{Bit: factPrototype, Text: "constructor"},
	{Bit: factPrototype, Text: "classloader"},
	{Bit: factPrototype, Text: "class."},
}

// Pre-stream values, fragments, and independent transport views have no
// complete stream track. They use the same declarations as a single DFA.
var independentFieldLiterals = func() *ragel.LiteralMask {
	m, err := ragel.CompileLiteralMask(fieldLiterals)
	if err != nil {
		panic(err)
	}
	return m
}()

func fieldPrototype(sc *ragel.Scratch, decoded bool, b []byte, m *[4]uint64) bool {
	if len(b) < 5 {
		return false
	}
	if maskHas(m, '[') || maskHas(m, ']') {
		return true
	}
	if sc != nil {
		tr, n := ragel.TrackRaw, sc.Stats.BytesTotal
		if decoded {
			tr, n = ragel.TrackDecoded, sc.Stats.NormLen
		}
		if len(b) == n {
			if facts, ok := sc.LiteralFacts(tr); ok {
				return facts&(1<<factPrototype) != 0
			}
		}
	}
	bits, _ := independentFieldLiterals.MatchesMasked(b, m)
	return bits&(1<<factPrototype) != 0
}
