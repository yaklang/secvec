package secvec

import "github.com/yaklang/minirehs/ragel"

type reactiveGateSpec struct {
	anyScalarMask       [4]uint64
	anyIslandMask       [4]uint64
	qualifiedHead       ragel.MorphemeRuleID
	dispatchCmdHead     ragel.MorphemeRuleID
	dispatchDisplayHead ragel.MorphemeRuleID
}

// Shared by the full morpheme program and its projected first-token gate.
var islandHeadClasses = [...][]string{
	{"nslookup", "dig", "host", "ping", "ping6", "curl", "wget"},
	{"cmd"},
	{"echo", "printf"},
}

func registerReactiveGate(b *ragel.Builder, s *embedRulesSpec) {
	g := &s.reactive.gate

	clsQualified := b.MorphemeClass("gate_qualified_heads", islandHeadClasses[0]...)
	clsDispatchCmd := b.MorphemeClass("gate_dispatch_cmd", islandHeadClasses[1]...)
	clsDispatchDisplay := b.MorphemeClass("gate_dispatch_display", islandHeadClasses[2]...)

	g.qualifiedHead = b.AddMorphemeRule("gate_qualified_head",
		ragel.MorphStepIdentClass(clsQualified).AtFirst(),
	)
	g.dispatchCmdHead = b.AddMorphemeRule("gate_dispatch_cmd_head",
		ragel.MorphStepIdentClass(clsDispatchCmd).AtFirst(),
	)
	g.dispatchDisplayHead = b.AddMorphemeRule("gate_dispatch_display_head",
		ragel.MorphStepIdentClass(clsDispatchDisplay).AtFirst(),
	)

	reactiveSetRuleBit(&g.anyIslandMask, g.qualifiedHead)
	reactiveSetRuleBit(&g.anyIslandMask, g.dispatchCmdHead)
	reactiveSetRuleBit(&g.anyIslandMask, g.dispatchDisplayHead)
}
