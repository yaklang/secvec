package vecplan

import "github.com/yaklang/minirehs/ragel"

// AssignmentSurface is a separate spelling, without additional islands or
// a second language vocabulary. Structural classification is already provided
// by the two component grammars. The joint projection only needs a terminal,
// lexical surface and its declared action results.
func AssignmentSurface() (*ragel.GrammarPlan, error) {
	t := TextBinding()
	return ragel.CompileSchema(ragel.Schema{
		Words: surfaceWords(), Surface: surface(),
		Terminal: &ragel.TerminalSpec{Forms: t.Forms, Word: t.WholeWord, Rollup: t.Rollup},
	})
}

// KeepOverflow is about bounded candidate retention, never a verdict.
// The original spelling owns the separators. A word cannot extend across
// the '=' delimiter.
func KeepOverflow(f *ragel.ViewFacts) bool {
	if f.Has(PrototypeName) || f.Has(ConstructorName) {
		return true
	}
	m := &f.Mask
	return m[0]&retainedBytes[0] != 0 || m[1]&retainedBytes[1] != 0
}

var retainedBytes = func() (m [2]uint64) {
	for _, b := range "<>'\"\x60\x24{}();|/\\%" {
		m[b>>6] |= 1 << (b & 63)
	}
	return
}()
