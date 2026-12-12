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
	b.RuleFlag(foreign, ciLitGroupNoGate(b, "{{{", "}}}", "{%", "${", "#{", "*{", "{$", "<%", "<#", "@("))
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
	id := b.RegisterTrackState("display_expression", false, func() ragel.TrackState {
		return &displayExpression{result: result}
	})
	b.OnMatch(b.Lit("{{"), func(c *ragel.ActionCtx) {
		c.AddSlot(balance, -1)
		previous := c.Reg(result)
		if previous < 0 {
			return
		}
		c.SetReg(result, displayInvalid)
		if c.PrevByte() == '{' || c.PrevByte() == '$' {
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
	displayClose
)

type displayExpression struct {
	result    ragel.RegID
	previous  int32
	phase     displayPhase
	n         int
	word      [64]byte
	keyLen    int
	separator bool
	escaped   bool
}

func (d *displayExpression) Reset() {
	d.phase, d.n, d.keyLen, d.previous, d.separator, d.escaped = displayStart, 0, 0, 0, false, false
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
		} else if (b == '_' || b == '.' || b == '-') && d.keyLen > 0 && !d.separator {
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
			return true
		}
		if b != '}' {
			return false
		}
		d.phase = displayClose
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
	return verifiedDisplay(e, sc, tr)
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
