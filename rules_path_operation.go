package secvec

import "github.com/yaklang/minirehs/ragel"

// A route slug can contain a delimited command with form-style spacing.
// Treat a plus as a separator only inside this production. Do not change
// URL decoding, query parsing or any of the legacy chain counts.
func (m *docContextModule) pathOperation(b *ragel.Builder) {
	f := b.Flag("path_delay")
	m.spec.flags.pathDelay = f
	start := b.Reg("path_delay_open")
	// The activation records a delimiter offset. At EOF the grammar has
	// certified the number and suffix. Compare only the two boundary pairs.
	const tail = `[+ \t]{1,4}[0-9]{1,5}(?:[;&]["']?|\x60|\n|#)?`
	id, err := b.DefineASCIIDFA("path_delay", false, tail, 32, ragel.EffectAction(func(c *ragel.ActionCtx) {
		if closedDelay(c.TrackBytes(), int(c.Reg(start))) {
			c.SetFlag(f)
		}
	}))
	if err != nil {
		panic(err)
	}
	delims := ragel.BuildByteSetMask(";&|\x60\n")
	b.OnMatch(b.GuardPrevInSet(delims, b.AnyLitI("sleep")), func(c *ragel.ActionCtx) {
		if c.MatchStart() > 1 && !c.InCodeFence() {
			c.SetReg(start, int32(c.MatchStart()-1))
			c.RestartDFA(id)
		}
	})
}

// closedDelay checks delimiter agreement after the suffix matched.
// Require a prefix in this same segment and reject escaped delimiters.
func closedDelay(v []byte, i int) bool {
	n := len(v)
	if i <= 0 || i >= n-1 || v[i-1] == '\\' {
		return false
	}
	pre, op, last := v[i-1], v[i], v[n-1]
	switch op {
	case '\x60', '\n':
		return last == op
	case '|', '&':
		// A pipe or conditional join can end at the number or a
		// trailing comment marker. A single ampersand cannot.
		if last >= '0' && last <= '9' || last == '#' {
			return (op == '|' && pre != '|') || (pre == op && i > 1)
		}
	}
	if op != ';' && op != '&' {
		return false
	}
	if pre == '\'' || pre == '"' {
		return i > 1 && last == pre && v[n-2] == op
	}
	return pre != op && last == op
}
