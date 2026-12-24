package secvec

import "github.com/yaklang/minirehs/ragel"

type reactiveGateSpec struct {
	anyScalarMask [4]uint64
	anyIslandMask [4]uint64
}

func registerReactiveGate(b *ragel.Builder, s *embedRulesSpec) {
	_ = b
	_ = s
}
