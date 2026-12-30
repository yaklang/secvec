package secvec

import (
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
