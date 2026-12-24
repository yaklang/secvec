package secvec

import "github.com/yaklang/minirehs/ragel"

type reactiveWebDataSpec struct {
	browserMask   [4]uint64
	nosqlMask     [4]uint64
	objTmplMask   [4]uint64
	structArgMask [4]uint64
	anyMask       [4]uint64
}

func registerReactiveWebData(b *ragel.Builder, s *embedRulesSpec) {
	_ = b
	_ = s
}
