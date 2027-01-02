package secvec

import "github.com/yaklang/minirehs/ragel"

var (
	cbAlphaMask    = ragel.BuildByteSetMask("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
	cbAlnumMask    = ragel.BuildByteSetMask("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
	cbWordMask     = ragel.BuildByteSetMask("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")
	cbSpaceTabMask = ragel.BuildByteSetMask(" \t")
	cbXMLNsMask    = ragel.BuildByteSetMask("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-:")

	// Valid or chain-continuing bytes immediately preceding "../":
	// '(', '`', '"', '\'', '.', '/', ' ', ':' plus UTF-8 high bytes 0x80..0xFF.
	cbRelValidOrChainPrevMask = func() [4]uint64 {
		m := ragel.BuildByteSetMask("(\x60\"'./ :")
		m[2] = ^uint64(0)
		m[3] = ^uint64(0)
		return m
	}()
	cbRelInvalidPrevMask = invertByteSetMask(cbRelValidOrChainPrevMask)

	// Bytes that cannot precede "/../" (valid are '"', '\'', '.', or ASCII word bytes).
	cbRelInvalidSlashPrevMask = invertByteSetMask(ragel.BuildByteSetMask("\"'." + "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_"))

	// Valid first bytes after "{{" in displayExpression.
	cbDisplayStartMask    = ragel.BuildByteSetMask(" \t.tTgGlLiImMsScCeE")
	cbNotDisplayStartMask = invertByteSetMask(cbDisplayStartMask)
	cbDisplayForbidPrev   = ragel.BuildByteSetMask("{$")
)

func invertByteSetMask(m [4]uint64) [4]uint64 {
	return [4]uint64{^m[0], ^m[1], ^m[2], ^m[3]}
}

type reactiveCallbacksSpec struct {
	anyMask [4]uint64
}

func registerReactiveCallbacks(b *ragel.Builder, s *embedRulesSpec) {
	_ = b
	_ = s
}
