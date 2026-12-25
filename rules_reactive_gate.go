package secvec

import "github.com/yaklang/minirehs/ragel"

type reactiveGateSpec struct {
	anyScalarMask       [4]uint64
	anyIslandMask       [4]uint64
	qualifiedHead       ragel.MorphemeRuleID
	dispatchCmdHead     ragel.MorphemeRuleID
	dispatchDisplayHead ragel.MorphemeRuleID
}

func registerReactiveGate(b *ragel.Builder, s *embedRulesSpec) {
	g := &s.reactive.gate

	clsQualified := b.MorphemeClass("gate_qualified_heads",
		"nslookup", "dig", "host", "ping", "ping6", "curl", "wget",
	)
	clsDispatchCmd := b.MorphemeClass("gate_dispatch_cmd", "cmd")
	clsDispatchDisplay := b.MorphemeClass("gate_dispatch_display", "echo", "printf")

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
