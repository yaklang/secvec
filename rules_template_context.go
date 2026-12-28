package secvec

import "github.com/yaklang/minirehs/ragel"

// A template closing quote is also a common end of a translation call.
// Recognize the complete display syntax on one track. An unfinished or
// unsupported expression poisons that track, even if a later one is valid.
// A field must contain a literal display key. References alone cannot
// excuse template evidence.
const (
	displayInvalid   int32 = -1
	displayReference int32 = 1
	displayLiteral   int32 = 2
	displayJSON      int32 = 3
)

func (m *docContextModule) displayExpressions(b *ragel.Builder) {
	foreign := b.Flag("foreign_display")
	m.spec.flags.foreignDisplay = foreign
	b.RuleFlag(foreign, ciLitGroup(b, "{{{", "}}}", "{%", "${", "#{", "*{", "{$", "<%", "<#", "@("))
	balance := b.Slot("display_balance")
	m.spec.slots.displayBalance = balance
	b.RuleCount(balance, 1, b.Lit("}}"))
	// A count lets the HTTP layer account for each entity without
	// visiting the string again. Never infer its spelling from length.
	angles := b.Slot("display_angles")
	m.spec.slots.displayAngles = angles
	b.RuleCount(angles, 1, ragel.Alt(b.Lit("&lt;"), b.Lit("&gt;")))
	result := b.Reg("display_expression")
	m.spec.regs.displayExpression = result
	icon := b.Flag("sized_icon")
	m.spec.flags.sizedIcon = icon
	poison := b.Flag("display_poison")
	b.RuleCount(balance, -1, b.Lit("{{"))
	b.RuleFlag(foreign, b.GuardPrevInSet(cbDisplayForbidPrev, b.Lit("{{")))
	b.RuleFlag(foreign, b.GuardNextInSet(cbNotDisplayStartMask, b.Lit("{{")))
	id := b.RegisterTrackState("display_expression", false, func() ragel.TrackState {
		return &displayExpression{result: result, sized: icon, poison: poison}
	})
	b.OnMatch(b.GuardFlagClear(foreign, b.GuardFlagClear(poison, b.GuardPrevNot('{', b.GuardPrevNot('$', b.GuardNextBoundary(cbDisplayStartMask, b.Lit("{{")))))), func(c *ragel.ActionCtx) {
		previous := c.Reg(result)
		if previous < 0 {
			c.SetFlag(poison)
			return
		}
		c.SetReg(result, displayInvalid)
		if c.PrevByte() == '{' || c.PrevByte() == '$' {
			c.SetFlag(poison)
			return
		}
		rem := c.TrackBytes()[c.MatchEnd():]
		d := displayExpression{result: result, sized: icon, poison: poison, previous: previous}
		for i := 0; i < len(rem); i++ {
			if !d.Step(c, rem[i]) {
				if c.Reg(result) < 0 {
					c.SetFlag(poison)
				}
				return
			}
		}
		if c.Track() != ragel.TrackDecoded {
			c.SetFlag(poison)
			return
		}
		c.EnterSubMachine(id)
		c.TrackState(id).(*displayExpression).previous = previous
	})
}

type displayPhase uint8

const (
	displayStart displayPhase = iota
	displayWord
	displayArgument
	displayQuote
	displayKey
	displayEndQuote
	displayAfterKey
	displayIconSize
	displayBeforeClass
	displayClose
)

type displayExpression struct {
	result    ragel.RegID
	sized     ragel.FlagID
	poison    ragel.FlagID
	previous  int32
	phase     displayPhase
	n         int
	word      [64]byte
	keyLen    int
	separator bool
	escaped   bool
	icon      bool
	size      int
}

func (d *displayExpression) Reset() {
	d.phase, d.n, d.keyLen, d.previous, d.separator, d.escaped = displayStart, 0, 0, 0, false, false
	d.icon, d.size = false, 0
}
func (d *displayExpression) OnEOF(*ragel.ActionCtx) {}

func (d *displayExpression) Step(c *ragel.ActionCtx, b byte) bool {
	space := b == ' ' || b == '\t'
	switch d.phase {
	case displayStart:
		if space {
			return true
		}
		d.phase = displayWord
		fallthrough
	case displayWord:
		if isASCIIAlphaByte(b) || b == '.' || jsonDigit(b) || b == '_' {
			if d.n >= len(d.word) {
				return false
			}
			d.word[d.n] = asciiLowerLUT[b]
			d.n++
			return true
		}
		if d.n == 0 {
			return false
		}
		switch string(d.word[:d.n]) {
		case "t", "tr", "translate", "gettext", "localize", "i18n", "trans", "msg", "svg",
			".t", ".tr", ".translate", ".i18n", ".i18n.tr", "i18n.tr", "locale.tr", ".locale.tr", "ctx.locale.tr":
			if !space {
				return false
			}
			d.icon = string(d.word[:d.n]) == "svg"
			d.phase = displayArgument
			return true
		case "else", "end":
		default:
			if !displayProperty(d.word[:d.n]) {
				return false
			}
		}
		if space {
			d.phase = displayAfterKey
		} else if b == '}' {
			d.phase = displayClose
		} else {
			return false
		}
	case displayArgument:
		if space {
			return true
		}
		if b == '\\' {
			d.escaped = true
			d.phase = displayQuote
			return true
		}
		fallthrough
	case displayQuote:
		if b != '"' {
			return false
		}
		d.phase = displayKey
	case displayKey:
		if b == '"' || b == '\\' {
			if d.keyLen == 0 || d.separator || d.escaped != (b == '\\') {
				return false
			}
			if d.escaped {
				d.phase = displayEndQuote
			} else {
				d.phase = displayAfterKey
			}
			return true
		}
		if d.keyLen >= 96 {
			return false
		}
		if isASCIIAlphaByte(b) || jsonDigit(b) {
			d.separator = false
		} else if (b == '_' || b == '-' || b == '.' && d.size == 0 || b == ' ' && d.size != 0) && d.keyLen > 0 && !d.separator {
			d.separator = true
		} else {
			return false
		}
		d.keyLen++
	case displayEndQuote:
		if b != '"' {
			return false
		}
		d.phase = displayAfterKey
	case displayAfterKey:
		if space {
			if d.icon {
				d.phase = displayIconSize
			}
			return true
		}
		if b != '}' {
			return false
		}
		d.phase = displayClose
	case displayIconSize:
		// Only a literal pixel size, optionally followed by quoted CSS
		// class names. Never accept a second helper, variable or pipe.
		if jsonDigit(b) {
			d.size = d.size*10 + int(b-'0')
			return d.size > 0 && d.size <= 256
		}
		if space {
			if d.size != 0 {
				d.phase = displayBeforeClass
			}
			return true
		}
		if b != '}' {
			return false
		}
		d.phase = displayClose
	case displayBeforeClass:
		if space {
			return true
		}
		if b == '}' {
			d.phase = displayClose
			return true
		}
		// Reuse the literal parser. Both strings must use the same
		// quote spelling. There is at most one list of classes.
		d.icon, d.keyLen = false, 0
		if d.escaped {
			d.phase = displayQuote
			return b == '\\'
		}
		d.phase = displayKey
		return b == '"'
	case displayClose:
		if b == '}' {
			value := displayReference
			if d.keyLen > 0 {
				value = displayLiteral
				if d.escaped {
					value = displayJSON
				}
				if d.previous >= displayLiteral && value != d.previous {
					return false
				}
			}
			if d.size > 0 {
				c.SetFlag(d.sized)
			}
			c.SetReg(d.result, max(d.previous, value))
		}
		return false
	}
	return true
}

func displayProperty(s []byte) bool {
	// Only simple display fields. Calling a method, walking a property
	// chain or evaluating an expression cannot satisfy this production.
	switch string(s) {
	case ".name", ".title", ".label", ".id", ".value", ".text", ".description", ".date", ".count", ".index", ".url", ".path":
		return true
	}
	return false
}

func displayField(e *payloadRulesEngine, sc *ragel.Scratch, jsonString bool) bool {
	tr := ragel.TrackRaw
	if sc.Stats.HasDecoded {
		// An invalid raw expression cannot be repaired by a different track.
		if sc.TrackReg(tr, e.regs.displayExpression) < 0 || sc.TrackHasFlag(tr, e.flags.foreignDisplay) {
			return false
		}
		tr = ragel.TrackDecoded
	}
	if !jsonString && sc.TrackReg(tr, e.regs.displayExpression) != displayLiteral {
		return false
	}
	return verifiedDisplay(e, sc, tr) && corroborateIcon(e, sc, tr)
}

// A size introduces a multi-argument helper. In addition to the closed
// grammar require the content model to recognize a template on the same
// lane. An encoded field must be classified by its decoded statistics.
// The model cannot authorize an expression the grammar rejected.
func corroborateIcon(e *payloadRulesEngine, sc *ragel.Scratch, tr ragel.TrackKind) bool {
	if !sc.TrackHasFlag(tr, e.flags.sizedIcon) {
		return true
	}
	st := &sc.Stats
	if st.BytesTotal > 4096 || st.HasFences || sc.TrackChainHits(tr, e.ids.xssEventAttr) != 0 {
		return false
	}
	if tr == ragel.TrackDecoded {
		if !st.HasDecoded || st.NormLen == 0 {
			return false
		}
		v := projectNormalized(e, sc)
		p, err := v.Scores()
		return err == nil && p[ContentTemplate] >= .9
	}
	v := projectContent(e, sc, summaryDecodeBytes)
	p, err := v.ScoresAt(ContentV2)
	return err == nil && p[ContentTemplate] >= .9
}

func verifiedDisplay(e *payloadRulesEngine, sc *ragel.Scratch, tr ragel.TrackKind) bool {
	f, id := &e.flags, &e.ids
	if sc.TrackReg(tr, e.regs.displayExpression) < displayLiteral || sc.TrackHasFlag(tr, f.foreignDisplay) ||
		sc.TrackUnfencedHits(tr, id.sstiExprGadget) == 0 || sc.TrackChainHits(tr, id.sstiReflect) != 0 ||
		sc.TrackHasFlag(tr, f.sstiDoubleBraceGadget) || sc.TrackHasFlag(tr, f.unclosedDoubleBrace) || sc.TrackHasFlag(tr, f.tmplAngleDelims) ||
		sc.TrackSlot(tr, e.slots.displayBalance) != 0 || sc.TrackSlot(tr, e.slots.arithProbeScore) != 0 {
		return false
	}
	// The display production proves only the expressions. Markup in
	// the rest of the field can be attenuated by a document feature.
	// Preserve these witnesses even below the pooled cue threshold.
	return !sc.TrackHasFlag(tr, f.hardXSS) && !sc.TrackHasFlag(tr, f.xxeActive) &&
		sc.TrackChainHits(tr, id.xssDangerTagSink) == 0 && sc.TrackChainHits(tr, id.xssScriptOpen) == 0 &&
		sc.TrackChainHits(tr, id.xssDirectCall) == 0 && sc.TrackChainHits(tr, id.xssPseudoProto) == 0
}

func displayFieldOutput(e *payloadRulesEngine, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, jsonString bool) bool {
	tr := ragel.TrackRaw
	if st.HasDecoded {
		if acts.Register(tr, e.regs.displayExpression) < 0 || acts.Flag(tr, e.flags.foreignDisplay) {
			return false
		}
		tr = ragel.TrackDecoded
	}
	if !jsonString && acts.Register(tr, e.regs.displayExpression) != displayLiteral {
		return false
	}
	return verifiedDisplayOutput(e, acts, tr) && corroborateIconOutput(e, out, st, acts, tr)
}

func corroborateIconOutput(e *payloadRulesEngine, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, tr ragel.TrackKind) bool {
	if !acts.Flag(tr, e.flags.sizedIcon) {
		return true
	}
	if st.BytesTotal > 4096 || st.HasFences || acts.Chain(tr, e.ids.xssEventAttr).Hits != 0 {
		return false
	}
	if tr == ragel.TrackDecoded {
		if !st.HasDecoded || st.NormLen == 0 {
			return false
		}
		v := projectNormalizedWithFacts(e, st, acts)
		p, err := v.Scores()
		return err == nil && p[ContentTemplate] >= .9
	}
	v := projectContentOutput(e, out, st, summaryDecodeBytes)
	p, err := v.ScoresAt(ContentV2)
	return err == nil && p[ContentTemplate] >= .9
}

func verifiedDisplayOutput(e *payloadRulesEngine, acts ragel.ActionFacts, tr ragel.TrackKind) bool {
	f, id := &e.flags, &e.ids
	if acts.Register(tr, e.regs.displayExpression) < displayLiteral || acts.Flag(tr, f.foreignDisplay) ||
		acts.Chain(tr, id.sstiExprGadget).Unfenced == 0 || acts.Chain(tr, id.sstiReflect).Hits != 0 ||
		acts.Flag(tr, f.sstiDoubleBraceGadget) || acts.Flag(tr, f.unclosedDoubleBrace) || acts.Flag(tr, f.tmplAngleDelims) ||
		acts.Slot(tr, e.slots.displayBalance) != 0 || acts.Slot(tr, e.slots.arithProbeScore) != 0 {
		return false
	}
	return !acts.Flag(tr, f.hardXSS) && !acts.Flag(tr, f.xxeActive) &&
		acts.Chain(tr, id.xssDangerTagSink).Hits == 0 && acts.Chain(tr, id.xssScriptOpen).Hits == 0 &&
		acts.Chain(tr, id.xssDirectCall).Hits == 0 && acts.Chain(tr, id.xssPseudoProto).Hits == 0
}
