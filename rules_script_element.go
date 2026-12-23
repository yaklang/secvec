package secvec

import (
	"unicode"
	"unicode/utf8"

	"github.com/yaklang/minirehs/ragel"
)

// Anchor to the original field. An encoded example, a bare script
// keyword, documentation and an inert script data block must not make
// a scoring window. Keep the end of the *whole* element, not a hint
// from a call or a tag on another track.
func (m *docContextModule) scriptElement(b *ragel.Builder) {
	const (
		// Exclude data blocks and component declarations. Promote only
		// an expression or call occupying the entire inline element.
		path   = `[a-z_$][a-z0-9_$]*(?:\.[a-z_$][a-z0-9_$]*)*`
		inline = `>[ \t]*` + path + `[ \t]*(?:\([^<>\r\n]*\)[ \t]*)?;?[ \t]*</script[ \t]*>`
		remote = `(?:https?:)?//[a-z0-9][a-z0-9_./?&=:#%-]*`
		source = `[ \t]+src[ \t]*=[ \t]*(?:` + remote + `|'` + remote + `'|"` + remote + `")[ \t]*>`
	)
	end := b.Reg("script_element_end")
	m.spec.regs.scriptEnd = end
	m.spec.regs.activeMarkup = b.Reg("active_markup_region")
	install := func(name, prefix, expr string) {
		id, err := b.DefineASCIIPrefixDFA(name, false, "(?i:"+expr+")", 192, ragel.EffectAction(func(c *ragel.ActionCtx) {
			n := c.RawEnd()
			if n > 0 && n <= 512 && !c.InCodeFence() {
				c.SetReg(end, int32(n))
			}
		}))
		if err != nil {
			panic(name + ": " + err.Error())
		}
		b.PrefixEnterDFA(ragel.PrefixSOI, ragel.TrackMaskRaw, true, id, prefix)
	}
	install("inline_script", "<script", inline+"|"+source)
	install("svg_script", "<svg>", "[ \t]*<script"+inline+"[ \t]*</svg>")
}

// A trailing word should not dilute the morphology of a complete script.
// Keep the full field when the suffix might have independent syntax.
func scriptElementEnd(sc *ragel.Scratch, e *payloadRulesEngine, raw []byte) int {
	n := int(sc.TrackReg(ragel.TrackRaw, e.regs.scriptEnd))
	if n <= 0 || n > len(raw) || len(raw) > defaultTargetSegmentBytes || sc.Stats.HasFences {
		return 0
	}
	for tail := raw[n:]; len(tail) > 0; {
		c := tail[0]
		if c < utf8.RuneSelf {
			if !isWordByte(c) && c != ' ' && c != '\t' && c != '.' && c != ',' && c != '!' && c != '?' && c != '-' {
				return 0
			}
			tail = tail[1:]
		} else {
			r, size := utf8.DecodeRune(tail)
			if !unicode.IsLetter(r) && !unicode.IsNumber(r) {
				return 0
			}
			tail = tail[size:]
		}
	}
	return n
}

// A segment-level model label can change with suffix length even when
// the same closed element is present. Preserve the original Prediction
// and report the independent, localized behavior separately.
func (s *payloadStream) locateScript(r *PayloadDetection) {
	if r.Prediction.AllowlistVetoed || s.sum.benignSerialized || s.sum.inCodeFence || s.ws.mathFoldCount != 0 ||
		!behaviorScalar(&s.vector) || s.vector[DimPrimXSSTagDOM] < .8 {
		return
	}
	if n := scriptElementEnd(s.ws.sc, s.engine, s.raw); n != 0 {
		r.Alert, r.Review, r.Family = true, false, ClassXSS
		r.Risk, r.Source = 1, PayloadFromBehavior
		r.Evidence = PayloadMatch{ByteEnd: n, Localized: true, DominantChain: "script_element"}
	}
}
