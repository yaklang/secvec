package secvec

import "github.com/yaklang/minirehs/ragel"

// Preserve the public chain vocabulary. Comparisons between arbitrary
// numeric constants need not be tautologies. Keep the entire predicate
// on the same track, beginning at a quote and ending at a line comment.
func (m *docContextModule) quotedComparison(b *ragel.Builder) {
	const (
		space   = `[ \t]*`
		integer = `[0-9]{1,20}`
		expr    = space + integer + space + `(?:=|<>|!=|[<>]=?)` + space + integer + space + `(?:--|#)` + space + `-?` + space
	)
	flag := b.Flag("quoted_comparison")
	m.spec.flags.quotedComparison = flag
	id, err := b.DefineASCIIDFA("quoted_comparison", false, expr, 96, ragel.EffectSetFlag(flag))
	if err != nil {
		panic(err)
	}
	lead := safeLitGroupOpt(b, false, "' or ", "\" or ", "' and ", "\" and ", "' xor ", "\" xor ",
		"') or ", "\") or ", "') and ", "\") and ")
	b.OnMatch(lead, func(c *ragel.ActionCtx) {
		if c.PrevByte() != '\\' && !c.InCodeFence() {
			c.RestartDFA(id)
		}
	})
}
