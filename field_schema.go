package secvec

import "github.com/yaklang/minirehs/ragel"

// Compile shared field grammars once. A match is only a description of
// syntax. Field role, fragmentation, transform limits and evidence checks
// still decide whether a fast path is allowed.
func compileWireForms(exprs ...string) *ragel.ASCIIClassifier {
	return compileBoundedWireForms(512, exprs...)
}

func compileBoundedWireForms(maxStates int, exprs ...string) *ragel.ASCIIClassifier {
	c, err := ragel.CompileASCIIClassifier(exprs, maxStates)
	if err != nil {
		panic(err)
	}
	return c
}

// A fact is passive. It cannot provide an alert, a rank, or a family
// without the rule's independent structure and field-role checks.
const factPrototype = 0

var prototypeLiterals = []ragel.LiteralBit{
	{Bit: factPrototype, Text: "__proto__"},
	{Bit: factPrototype, Text: "prototype"},
	{Bit: factPrototype, Text: "constructor"},
	{Bit: factPrototype, Text: "classloader"},
	{Bit: factPrototype, Text: "class."},
}

func compileFieldLiterals(spec []ragel.LiteralBit) *ragel.LiteralMask {
	m, err := ragel.CompileLiteralMask(spec)
	if err != nil {
		panic(err)
	}
	return m
}

var prototypeOnly = compileFieldLiterals(prototypeLiterals)
