package vecplan

import "github.com/yaklang/minirehs/ragel"

// BoundActions augments the shared dictionary. Each bit is local to a
// single action track. A label, an unmatched opener or a call that occurs
// in another attribute cannot finish the production.
type BoundActions struct{ Handler, Projection ragel.FlagID }

func DeclareBoundActions(b *ragel.Builder) BoundActions {
	x := BoundActions{b.Flag("handler_group"), b.Flag("literal_projection")}
	const gap = `[ \t\r\n]*`
	const callee = `(?:(?:window|document|self)\.)?(?:alert|prompt|confirm|eval|fetch|settimeout|open|write|print|focus|close)`
	// Nested simple operands are accepted. `uotes belong to an argument,
	// never to the next attribute or markup element.
	const atom = `(?:[^()<>;"'\r\n]|"[^"<>\r\n]*"|'[^'<>\r\n]*')`
	const group = `\((?:` + atom + `|\(` + atom + `*\))*\)`
	id, err := b.DefineASCIIPrefixDFA("handler_group", false, `(?i:[a-z]{3,18}`+gap+`=`+gap+`["']?`+gap+callee+gap+group+`)`, 256, ragel.EffectSetFlag(x.Handler))
	if err != nil {
		panic(err)
	}
	event := b.GuardTagAttribute(125, 19, 120, b.AnyLitI(" on", "/on", "\ton", "\non", "\ron", "'on", "\"on"))
	b.RuleRestartDFA(id, b.GuardNotInFence(event))

	// A plus remains literal for the query grammar. Certain argument
	// languages also use it as a separator. Accept only a completed
	// projection with a bounded literal list and an unambiguous left edge.
	const blanks = `[+ \t]+`
	const literals = `(?:null|[0-9]+)`
	proj, err := b.DefineASCIIDFA("literal_projection", false, `(?i:`+blanks+`(?:(?:all|distinct)`+blanks+`)?select`+blanks+literals+`(?:[+ \t]*,[+ \t]*`+literals+`)*[+ \t]*(?:(?:--|#)[+ \t]*)?)`, 128, ragel.EffectSetFlag(x.Projection))
	if err != nil {
		panic(err)
	}
	b.RuleRestartDFA(proj, b.GuardNotInFence(b.GuardPrevInSet(ragel.BuildByteSetMask("+\t )'\""), b.LitI("union"))))
	return x
}
