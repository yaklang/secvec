package secvec

import "github.com/yaklang/minirehs/ragel"

// A route slug can contain a delimited command with form-style spacing.
// Treat a plus as a separator only inside this production. Do not change
// URL decoding, query parsing or any of the legacy chain counts.
func (m *docContextModule) pathOperation(b *ragel.Builder) {
	f := b.Flag("path_delay")
	m.spec.flags.pathDelay = f
	start := b.Reg("path_delay_open")
	// The activation packs the two opening boundary bytes (pre, op) and
	// whether i > 1. At EOF the grammar has certified the number and suffix;
	// compare only the two opening and two closing boundary bytes.
	const tail = `[+ \t]{1,4}[0-9]{1,5}(?:[;&]["']?|\x60|\n|#)?`
	id, err := b.DefineASCIIDFA("path_delay", false, tail, 32, ragel.EffectAction(func(c *ragel.ActionCtx) {
		lb := c.Lookbehind(2)
		if len(lb) == 2 && closedDelayPacked(c.Reg(start), lb[0], lb[1]) {
			c.SetFlag(f)
		}
	}))
	if err != nil {
		panic(err)
	}
	delims := ragel.BuildByteSetMask(";&|\x60\n")
	b.OnMatch(b.GuardPrevInSet(delims, b.AnyLitI("sleep")), func(c *ragel.ActionCtx) {
		if c.MatchStart() > 1 && !c.InCodeFence() {
			lb := c.Lookbehind(2)
			if len(lb) == 2 {
				packed := int32(lb[0])<<8 | int32(lb[1])
				if c.MatchStart() > 2 {
					packed |= 1 << 16
				}
				c.SetReg(start, packed)
				c.RestartDFA(id)
			}
		}
	})
}

// closedDelayPacked checks delimiter agreement after the suffix matched.
// Require a prefix in this same segment and reject escaped delimiters.
func closedDelayPacked(packed int32, prev2, last byte) bool {
	if packed == 0 {
		return false
	}
	pre := byte((packed >> 8) & 0xff)
	op := byte(packed & 0xff)
	gt1 := packed&(1<<16) != 0
	if pre == '\\' {
		return false
	}
	switch op {
	case '\x60', '\n':
		return last == op
	case '|', '&':
		// A pipe or conditional join can end at the number or a
		// trailing comment marker. A single ampersand cannot.
		if last >= '0' && last <= '9' || last == '#' {
			return (op == '|' && pre != '|') || (pre == op && gt1)
		}
	}
	if op != ';' && op != '&' {
		return false
	}
	if pre == '\'' || pre == '"' {
		return gt1 && last == pre && prev2 == op
	}
	return pre != op && last == op
}
