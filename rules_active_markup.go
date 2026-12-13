package secvec

import "github.com/yaklang/minirehs/ragel"

// Attribute name, interpreter and executable operation must be on the
// same track, in order. No cross-field or cross-attribute corroboration.
// Commit the first complete witness and preserve its raw byte interval.
func (m *docContextModule) activeMarkup(b *ragel.Builder) {
	const (
		ws     = `[ \t\r\n]*`
		open   = ws + `["']?` + ws
		prop   = `[a-z][a-z0-9-]*` + ws + `:` + ws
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
	call := `(?:` + token("alert") + "|" + token("confirm") + "|" + token("prompt") + `|eval|fetch|settimeout|window\.open|document\.write)` + ws + `\(`
	op := `(?:` + call + `|` + assign + `)`
	start, end := b.Reg("active_attribute_start"), b.Reg("active_attribute_end")
	m.spec.regs.attributeStart, m.spec.regs.attributeEnd = start, end
	boundary := ragel.BuildByteSetMask(" \t\r\n/\"'")
	attribute := func(name string, expr string, leads ...string) {
		from := b.Reg(name + "_anchor")
		id, err := b.DefineASCIIPrefixDFA(name, false, "(?i:"+expr+")", 256, ragel.EffectAction(func(c *ragel.ActionCtx) {
			if c.Reg(end) == 0 && !c.InCodeFence() && c.RawEnd() > int(c.Reg(from)) {
				c.SetReg(start, c.Reg(from))
				c.SetReg(end, int32(c.RawEnd()))
			}
		}))
		if err != nil {
			panic(name + ": " + err.Error())
		}
		b.OnMatch(b.GuardPrevBoundary(boundary, b.AnyLitI(leads...)), func(c *ragel.ActionCtx) {
			if c.Reg(end) == 0 && !c.InCodeFence() {
				c.SetReg(from, int32(c.RawStart()))
				c.RestartDFA(id)
			}
		})
	}
	// Legacy styles can evaluate a nested call. A layout property, the
	// word "expression" in text or a call in an unrelated tag is insufficient.
	attribute("style_evaluation", open+prop+token("expression")+ws+`\(`+ws+op, "style=")
	// Active URI schemes can contain embedded ASCII whitespace. Require
	// an executable operation, not an inert navigation placeholder.
	attribute("script_target", open+token("javascript")+ws+":"+ws+op, "href=", "src=", "action=", "formaction=")
}

func markupCandidate(v *PVec2x) bool {
	return v[Dim2xSuppressSourceCode] == 0 && v[Dim2xSuppressArticleHTML] == 0 && v[Dim2xSuppressMinifiedJS] == 0
}

func activeAttribute(sc *ragel.Scratch, e *payloadRulesEngine, tr ragel.TrackKind) (start, end int) {
	end = int(sc.TrackReg(tr, e.regs.attributeEnd))
	if end == 0 {
		return 0, 0
	}
	start = int(sc.TrackReg(tr, e.regs.attributeStart))
	if start < 0 || start >= end || end > sc.Stats.BytesTotal || sc.TrackTotalFenceToggles(tr) != 0 {
		return 0, 0
	}
	return start, end
}
