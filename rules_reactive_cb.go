package secvec

import "github.com/yaklang/minirehs/ragel"

type reactiveCallbacksSpec struct {
	anyMask [4]uint64
}

func registerReactiveCallbacks(b *ragel.Builder, s *embedRulesSpec) {
	_ = b
	_ = s
}
