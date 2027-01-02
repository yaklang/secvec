package fieldplan

import "github.com/yaklang/minirehs/ragel"

// Compile shared field grammars once. A match is only a description of
// syntax. Field role, fragmentation, transform limits and evidence checks
// still decide whether a fast path is allowed.
func CompileWireForms(exprs ...string) *ragel.ASCIIClassifier {
	return CompileBoundedWireForms(512, exprs...)
}

func CompileBoundedWireForms(maxStates int, exprs ...string) *ragel.ASCIIClassifier {
	c, err := ragel.CompileASCIIClassifier(exprs, maxStates)
	if err != nil {
		panic(err)
	}
	return c
}

// A fact is passive. It cannot provide an alert, a rank, or a family
// without the rule's independent structure and field-role checks.
const FactPrototype = 0

var prototypeLiterals = []ragel.LiteralBit{
	{Bit: FactPrototype, Text: "__proto__"},
	{Bit: FactPrototype, Text: "prototype"},
	{Bit: FactPrototype, Text: "constructor"},
	{Bit: FactPrototype, Text: "classloader"},
	{Bit: FactPrototype, Text: "class."},
}

func CompileFieldLiterals(spec []ragel.LiteralBit) *ragel.LiteralMask {
	m, err := ragel.CompileLiteralMask(spec)
	if err != nil {
		panic(err)
	}
	return m
}

var prototypeOnly = CompileFieldLiterals(prototypeLiterals)

func PrototypeLiterals() []ragel.LiteralBit {
	return append([]ragel.LiteralBit(nil), prototypeLiterals...)
}

func PrototypeOnly() *ragel.LiteralMask { return prototypeOnly }
