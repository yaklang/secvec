package secvec

import "github.com/yaklang/minirehs/ragel"

type reactiveProtocolIOSpec struct {
	cmdMask        [4]uint64
	uploadMask     [4]uint64
	pathMask       [4]uint64
	hppMask        [4]uint64
	serverMask     [4]uint64
	jsonParserMask [4]uint64
	anyMask        [4]uint64
}

func registerReactiveProtocolIO(b *ragel.Builder, s *embedRulesSpec) {
	_ = b
	_ = s
}
