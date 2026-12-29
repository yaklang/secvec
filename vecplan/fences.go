package vecplan

import "github.com/yaklang/minirehs/ragel"

// DeclareCodeFences establishes document context once per builder. A run
// of three or more delimiters toggles the Markdown context exactly once.
// Keep both HTML prefixes factored to avoid one-byte leading atoms.
func DeclareCodeFences(b *ragel.Builder) {
	b.GateToggle(ragel.CtxMarkdownFence, ragel.Alt(
		b.GuardPrevNot('`', b.LitI("```")),
		b.GuardPrevNot('~', b.LitI("~~~")),
	))
	b.GateEnter(ragel.CtxHTMLCodeBlock, ragel.Alt(b.AnyLitI("<code>", "<code "), b.AnyLitI("<pre>", "<pre ")))
	b.GateExit(ragel.CtxHTMLCodeBlock, ragel.Alt(b.LitI("</code>"), b.LitI("</pre>")))
}
