package secvec

import "github.com/yaklang/minirehs/ragel"

// Attribute name, interpreter and executable operation must be on the
// same track, in order. No cross-field or cross-attribute corroboration.
// Commit the first complete witness and preserve its raw byte interval.
func (m *docContextModule) activeMarkup(b *ragel.Builder) {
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
	m.spec.regs.attributeStart, m.spec.regs.attributeEnd = start, end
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
}

func behaviorScalar(v *PVec2x) bool {
	return v[Dim2xSuppressSourceCode] == 0 && v[Dim2xSuppressArticleHTML] == 0 && v[Dim2xSuppressMinifiedJS] == 0
}

// A compact markup fragment can have the same statistics as minified
// source. Only corroborate it with a call spanning the exact operation
// boundary. Attribute registers are raw offsets even on the decoded track.
func attributeCall(sc *ragel.Scratch, e *payloadRulesEngine, tr ragel.TrackKind) bool {
	a, z := activeAttribute(sc, e, tr)
	if z == 0 {
		return false
	}
	call, ok := unfencedSpan(sc, tr, e.ids.xssDirectCall)
	if !ok {
		return false
	}
	i, j := call.from, call.to
	if tr == ragel.TrackDecoded {
		i, j = sc.NormRawRange(i, j)
	}
	return a < i && i < z && z <= j
}

// Link an obfuscation witness to one enclosing script element. The
// opener and closer also feed several correlated lexical dimensions.
func packedScript(sc *ragel.Scratch, e *payloadRulesEngine, tr ragel.TrackKind, data []byte) bool {
	const closeTag = "</script>"
	n := len(data)
	if n < len(closeTag) || sc.TrackUnfencedHits(tr, e.ids.xssScriptOpen) != 1 {
		return false
	}
	open, ok := unfencedSpan(sc, tr, e.ids.xssScriptOpen)
	if !ok || open.from != 0 || open.to > n || data[open.to-1] != '>' {
		return false
	}
	end, ok := unfencedSpan(sc, tr, e.ids.xssDangerTagSink)
	if !ok || end.from != 0 || end.to != n || !httpEqualFold(data[n-len(closeTag):], closeTag) {
		return false
	}
	inner, ok := unfencedSpan(sc, tr, e.ids.packerObfusc)
	return ok && inner.from >= open.to && inner.to <= n-len(closeTag)
}

func activeAttribute(sc *ragel.Scratch, e *payloadRulesEngine, tr ragel.TrackKind) (start, end int) {
	if sc == nil {
		return 0, 0
	}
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
