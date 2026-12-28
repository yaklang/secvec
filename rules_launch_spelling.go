package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// Only the word roles are specific to this detector. Quoting, mark
// ownership, alternatives and emitted offsets belong to the grammar.
var markedNativeWords = func() *ragel.MarkedWordsPlan {
	s := ragel.MarkedWordsSpec{
		Space: " \t", Break: ";", Pair: "&|", Quote: "'\"",
		Mark: '^', Alternate: 0x60, NoEscape: '\'', MarkedSpace: ' ', HeadLead: '/',
		Words: fieldplan.CompileWireForms("(?:(?:/usr)?/bin/)?(?i:cmd(?:\\.exe)?)", "(?i:/c|/k)"),
		Head:  1, Selector: 2,
	}
	for i := range s.Allowed {
		s.Allowed[i] = i >= ' ' && i < 127 || i == '\t'
		s.Escapable[i] = isASCIIAlphaByte(byte(i))
	}
	p, err := ragel.CompileMarkedWords(s)
	if err != nil {
		panic(err)
	}
	return p
}()

func escapedNativeProgram(b []byte) bool {
	return secVecTokenAssemblyPlan.EvalMarkedBytes(b)
}
