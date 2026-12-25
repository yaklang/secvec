package secvec

import "github.com/yaklang/minirehs/ragel"

// A comparison or a function name alone is common in prose, API filters
// and source. Accept only a complete predicate fragment on a single track.
// Keep these observations out of the shared lexical counts and embeddings.
func (m *docContextModule) scalarPredicates(b *ragel.Builder) {
	// Include vertical tab and form feed in the separator class. Do not
	// join operands across CR/LF or across a terminal comment.
	const (
		ws        = `[ \t\v\f]*`
		gap       = `[ \t\v\f]+`
		num       = `[0-9]+`
		atom      = `(?:` + num + `|'[0-9]+'|"[0-9]+")`
		op        = `(?:=|<>|!=|[<>]=?)`
		test      = atom + ws + op + ws + atom
		comment   = ws + `(?:--|#)` + ws + `-?` + ws
		join      = gap + `(?:and|or)` + gap
		constants = `(?:true|false|` + test + `(?:` + join + test + `)?)` + comment

		// Compare an extracted part of a server property, including
		// a possible conversion to a character code or length.
		property = `(?:(?:version|database|user|schema)` + ws + `\(` + ws + `\)|@@version)`
		arg      = ws + `,` + ws + num
		part     = `(?:mid|substr(?:ing)?|left|right)` + ws + `\(` + ws + property + arg + `(?:` + arg + `)?` + ws + `\)`
		chunk    = `(?:left|right)` + ws + `\(` + ws + part + arg + ws + `\)`
		fold     = `(?:lower|upper)` + ws + `\(` + ws + part + ws + `\)`
		code     = `(?:ascii|ord|length|char_length|hex)` + ws + `\(` + ws +
			`(?:` + part + `|` + fold + `|` + property + `)` + ws + `\)`
		rhs    = `(?:` + num + `|'[a-z0-9_]+'` + join + `'[0-9]+)`
		probe  = `(?:` + part + `|` + code + `|` + chunk + `)` + ws + op + ws + rhs + `(?:` + comment + `)?`
		nested = `\(` + ws + `select` + gap + part + ws + op + ws + num + ws + `\)`
	)

	flag := b.Flag("bound_comparison")
	m.spec.flags.boundComparison = flag
	compile := func(name, expr string, limit int) ragel.DFAID {
		id, err := b.DefineASCIIDFA(name, false, expr, limit, ragel.EffectSetFlag(flag))
		if err != nil {
			panic(err)
		}
		return id
	}
	install := func(name string, lead ragel.Expr, expr string, limit int32) {
		id := compile(name, `(?i:`+ws+expr+ws+`)`, 768)
		lead = b.GuardOffsetBelow(limit, lead)
		b.OnMatch(b.GuardPrevBoundary(ragel.BuildByteSetMask(" \t\v\f"), lead), func(c *ragel.ActionCtx) {
			// The connector must be at the start, after one space,
			// or after an isolated quote or short number and a space.
			i := c.MatchStart()
			if c.InCodeFence() {
				return
			}
			v := c.TrackBytes()
			if i == 2 && !jsonDigit(v[0]) && v[0] != '\'' && v[0] != '"' ||
				i == 3 && !(jsonDigit(v[0]) && jsonDigit(v[1])) {
				return
			}
			c.RestartDFA(id)
		})
	}
	var leads []string
	for _, word := range []string{"and", "or", "xor", "having", "where"} {
		for _, sep := range []string{" ", "\t", "\v", "\f"} {
			leads = append(leads, word+sep)
		}
	}
	install("bound_comparison", b.AnyLitI(leads...),
		`(?:`+constants+`|`+probe+`|`+nested+`)`, 4)
	// An alias may have just one preceding space. It also needs
	// two comparisons and a terminal comment.
	install("aliased_comparison", b.LitI("as "),
		`[a-z_][a-z_0-9]*`+gap+`where`+gap+test+join+test+comment, 2)

	// An interrupted numeric argument, a list of ordinal positions and
	// a final comment. A literal '+' may occur in the comment suffix.
	const ordinal = `[1-9][0-9]*`
	const ordinalList = ordinal + `(?:` + ws + `,` + ws + ordinal + `)+`
	positions := compile("bound_ordinals", `(?i:`+gap+`by`+gap+ordinalList+ws+`(?:--|#)[+ \t]*)`, 128)
	b.OnMatch(b.GuardNotInFence(b.GuardOffsetBelow(9, b.AnyLitI("' order", "' group", "\" order", "\" group"))), func(c *ragel.ActionCtx) {
		i := c.MatchStart()
		if i > 0 && i <= 8 && isAllDigits(string(c.TrackBytes()[:i])) {
			c.RestartDFA(positions)
		}
	})

	// A closing parenthesis may delimit the connector. Account for
	// the matching opening parenthesis and every operand on this track.
	const grouped = `\(` + ws + num + ws + `\)`
	parenthesized := compile("bound_grouped", ws+grouped+ws+op+ws+grouped+comment, 64)
	b.OnMatch(b.GuardNotInFence(b.GuardOffsetBelow(10, b.AnyLitI(")and", ")or", ")xor"))), func(c *ragel.ActionCtx) {
		i := c.MatchStart()
		if i > 1 && i <= 9 && c.TrackBytes()[0] == '(' && isAllDigits(string(c.TrackBytes()[1:i])) {
			c.RestartDFA(parenthesized)
		}
	})
}

// A pipe or a command word can also be part of a title. Require a
// leading operator and a complete directory operation with typed arguments.
func (m *docContextModule) scalarListings(b *ragel.Builder) {
	const (
		ws      = `[ \t]*`
		word    = `[a-z0-9_.-]+`
		drive   = `[a-z]:\\(?:[a-z0-9_. -]+\\)*[a-z0-9_. *?-]*`
		windows = `(?:/[a-z-]+[ \t]+)*` + drive
		unix    = `(?:-[a-z]+[ \t]+)+/(?:` + word + `/)*(?:` + word + `|\*)?`
	)
	flag := b.Flag("bound_listing")
	m.spec.flags.boundListing = flag
	listing := func(lead, name, expr string) {
		id, err := b.DefineASCIIDFA(name, false, `(?i:`+ws+expr+ws+`)`, 128, ragel.EffectSetFlag(flag))
		if err != nil {
			panic(err)
		}
		prefix := b.AnyLitI(lead+" ", lead+"\t")
		b.OnMatch(b.GuardNotInFence(b.GuardOffsetBelow(4, b.GuardPrevInSet(ragel.BuildByteSetMask(" \t|;&"), prefix))), func(c *ragel.ActionCtx) {
			i := c.MatchStart()
			if i < 1 || i > 3 {
				return
			}
			v := c.TrackBytes()
			if v[i-1] == ' ' || v[i-1] == '\t' {
				i--
			}
			op := v[0]
			if i == 1 && (op == '|' || op == ';' || op == '&') ||
				i == 2 && (op == '|' || op == '&') && v[1] == op {
				c.RestartDFA(id)
			}
		})
	}
	listing("dir", "directory_arguments", windows)
	listing("ls", "listing_arguments", unix)
}
