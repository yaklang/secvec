package secvec

import "github.com/yaklang/minirehs/ragel"

func comparisonSuffix(gap string) string {
	const integer = `[0-9]{1,20}`
	return gap + integer + gap + `(?:=|<>|!=|[<>]=?)` + gap + integer + gap + `(?:--|#)` + gap + `-?` + gap
}

// Preserve the public chain vocabulary. Comparisons between arbitrary
// numeric constants need not be tautologies. Keep the entire predicate
// on the same track, beginning at a quote and ending at a line comment.
func (m *docContextModule) quotedComparison(b *ragel.Builder) {
	expr := comparisonSuffix(`[ \t]*`)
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

// A path segment can contain a form-style SQL projection. A plus on
// its own has no special meaning. Require a boundary, both keywords,
// a complete list of constant columns and a line comment at the end
// of this segment. This never rewrites the decoded track.
func (m *docContextModule) pathProjection(b *ragel.Builder) {
	const (
		space = `[+\t ]+`
		opt   = `[+\t ]*`
		item  = `(?:null|[0-9]{1,20})`
		list  = item + `(?:` + opt + `,` + opt + item + `)*`
		expr  = `(?i:` + opt + `(?:(?:all|distinct)` + space + `)?select` + space +
			list + opt + `(?:--|#)` + opt + `-?` + opt + `)`
	)
	flag := b.Flag("path_projection")
	m.spec.flags.pathProjection = flag
	id, err := b.DefineASCIIDFA("path_projection", false, expr, 192, ragel.EffectSetFlag(flag))
	if err != nil {
		panic(err)
	}
	boundary := ragel.BuildByteSetMask("+\t )'\"")
	b.OnMatch(b.GuardPrevInSet(boundary, b.AnyLitI("union+", "union ")), func(c *ragel.ActionCtx) {
		if !c.InCodeFence() {
			c.RestartDFA(id)
		}
	})
}

// A literal plus is also valid in a path. Require two separators,
// an attached operand, a full comparison and a terminal line comment.
// Ordinary formulae and an isolated comparison are insufficient.
func (m *docContextModule) pathPredicate(b *ragel.Builder) {
	expr := comparisonSuffix(`[+ \t]*`)
	flag := b.Flag("path_predicate")
	m.spec.flags.pathPredicate = flag
	id, err := b.DefineASCIIDFA("path_predicate", false, expr, 96, ragel.EffectSetFlag(flag))
	if err != nil {
		panic(err)
	}
	left := ragel.BuildByteSetMask("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_)'\"")
	b.OnMatch(b.GuardPrevInSet(left, b.AnyLitI("+and+", "+or+", "+xor+", " and ", " or ", " xor ")), func(c *ragel.ActionCtx) {
		if (c.CurrentByte() == '+' || c.Track() == ragel.TrackDecoded) && !c.InCodeFence() {
			c.RestartDFA(id)
		}
	})
}
