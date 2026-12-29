package vecplan

import "github.com/yaklang/minirehs/ragel"

// AttributeRegisters belongs to the program built by DeclareActiveAttributes.
// The registers retain only the first complete raw interval per track.
type AttributeRegisters struct{ Start, End ragel.RegID }

// RawSpan reads the committed witness without borrowing any input bytes.
// An absent or ambiguous witness has the empty interval [0,0).
func (regs AttributeRegisters) RawSpan(actions ragel.ActionFacts, track ragel.TrackKind, total int) (start, end int) {
	end = int(actions.Register(track, regs.End))
	if end == 0 {
		return 0, 0
	}
	start = int(actions.Register(track, regs.Start))
	if start < 0 || start >= end || end > total || actions.FenceTransitions(track) != 0 {
		return 0, 0
	}
	return start, end
}

// DeclareActiveAttributes binds attribute name, interpreter and operation to the
// same track, in order. No cross-field or cross-attribute corroboration.
// Commit the first complete witness and preserve its raw byte interval.
func DeclareActiveAttributes(b *ragel.Builder) AttributeRegisters {
	const (
		ws     = `[ \t\r\n]*`
		open   = ws + `["']?` + ws
		prop   = `[A-Za-z][A-Za-z0-9-]*` + ws + `:` + ws
		assign = `(?:document\.[a-z][a-z0-9_]*|(?:window|document)\.location(?:\.href)?)` + ws + `=`
	)
	// The normalized lane represents stripped comments as spaces. Permit
	// gaps only within the fixed vocabulary of this production.
	token := func(word string) string {
		p := word[:1]
		for i := 1; i < len(word); i++ {
			p += ws + word[i:i+1]
		}
		return p
	}
	asciiWord := func(word string) string {
		var out []byte
		for i := 0; i < len(word); i++ {
			ch := word[i]
			if ch >= 'a' && ch <= 'z' {
				out = append(out, '[', ch-32, ch, ']')
			} else if ch >= 'A' && ch <= 'Z' {
				out = append(out, '[', ch, ch+32, ']')
			} else {
				out = append(out, ch)
			}
		}
		return string(out)
	}
	asciiToken := func(word string) string {
		p := asciiWord(word[:1])
		for i := 1; i < len(word); i++ {
			p += ws + asciiWord(word[i:i+1])
		}
		return p
	}
	call := `(?:` + token("alert") + "|" + token("confirm") + "|" + token("prompt") + `|eval|fetch|settimeout|window\.open|document\.write)` + ws + `\(`
	op := `(?:` + call + `|` + assign + `)`
	start, end := b.Reg("active_attribute_start"), b.Reg("active_attribute_end")

	boundary := ragel.BuildByteSetMask(" \t\r\n/\"'")
	attribute := func(name string, triggerExpr string, suffixExpr string) {
		from := b.Reg(name + "_anchor")
		id, err := b.DefineASCIIPrefixDFA(name, false, "(?i:"+suffixExpr+")", 256, ragel.EffectAction(func(c *ragel.ActionCtx) {
			if c.Reg(end) == 0 && !c.InCodeFence() && c.RawEnd() > int(c.Reg(from)) {
				c.SetReg(start, c.Reg(from))
				c.SetReg(end, int32(c.RawEnd()))
			}
		}))
		if err != nil {
			panic(name + ": " + err.Error())
		}
		b.OnMatch(b.GuardNotInFence(b.GuardPrevBoundary(boundary, b.Re(triggerExpr, 0))), func(c *ragel.ActionCtx) {
			if c.Reg(end) == 0 && !c.InCodeFence() {
				c.SetReg(from, int32(c.RawStart()))
				c.RestartDFA(id)
			}
		})
	}
	// Legacy styles can evaluate a nested call. Keep ordinary style="..."
	// attributes inside C99 Batch8 by requiring prop:exp before yielding.
	styleTrigger := asciiWord("style=") + open + prop + asciiToken("exp")
	attribute("style_evaluation", styleTrigger, ws+token("ression")+ws+`\(`+ws+op)

	// Active URI schemes can contain embedded ASCII whitespace. Guard both
	// unquoted and quoted leads in C99 AC so normal href/src/action attributes
	// neither yield to Go nor spawn a Glushkov runner.
	targetAnchor := b.Reg("script_target_anchor")
	targetTail := token("javascript") + ws + ":" + ws + op
	recordTarget := ragel.EffectAction(func(c *ragel.ActionCtx) {
		if c.Reg(end) == 0 && !c.InCodeFence() && c.RawEnd() > int(c.Reg(targetAnchor)) {
			c.SetReg(start, c.Reg(targetAnchor))
			c.SetReg(end, int32(c.RawEnd()))
		}
	})
	targetOpenID, err := b.DefineASCIIPrefixDFA("script_target", false, "(?i:"+open+targetTail+")", 256, recordTarget)
	if err != nil {
		panic("script_target: " + err.Error())
	}
	targetQuotedID, err := b.DefineASCIIPrefixDFA("script_target_quoted", false, "(?i:"+ws+targetTail+")", 256, recordTarget)
	if err != nil {
		panic("script_target_quoted: " + err.Error())
	}
	wsOrJMask := ragel.BuildByteSetMask(" \t\r\njJ")
	b.OnMatch(b.GuardNotInFence(b.GuardPrevBoundary(boundary, b.GuardNextInSet(wsOrJMask, b.AnyLitI("href=", "src=", "action=", "formaction=")))), func(c *ragel.ActionCtx) {
		if c.Reg(end) == 0 && !c.InCodeFence() {
			c.SetReg(targetAnchor, int32(c.RawStart()))
			c.ParkDFA(targetQuotedID)
			c.RestartDFA(targetOpenID)
		}
	})
	b.OnMatch(b.GuardNotInFence(b.GuardPrevBoundary(boundary, b.GuardNextInSet(wsOrJMask, b.AnyLitI(
		`href="`, `href='`, `src="`, `src='`, `action="`, `action='`, `formaction="`, `formaction='`,
	)))), func(c *ragel.ActionCtx) {
		if c.Reg(end) == 0 && !c.InCodeFence() {
			c.SetReg(targetAnchor, int32(c.RawStart()))
			c.ParkDFA(targetOpenID)
			c.RestartDFA(targetQuotedID)
		}
	})
	return AttributeRegisters{Start: start, End: end}
}
