package secvec

import (
	"bytes"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/asciispan"
)

func headerDelimiters(chars string) *asciispan.Table {
	var class [256]uint16
	for i := 0; i < len(chars); i++ {
		class[chars[i]] = asciispan.Stop
	}
	return asciispan.New(class)
}

// Token and header character sets.
var (
	wordDelimiters      = headerDelimiters(" \t")
	authorityDelimiters = headerDelimiters(" \t\r\n'\"<>`${};|\\@%?#")
)

func fastFindByte(b []byte, ch byte) int {
	return bytes.IndexByte(b, ch)
}

func fastFindLastByte(b []byte, ch byte) int {
	return bytes.LastIndexByte(b, ch)
}

// Position queries on an independent span. In particular, a lowercase
// declaration cannot silently acquire the semantics of a mixed-case key.
func fastSeekLowerNeedle(b []byte, needle string) int {
	if len(b) < len(needle) {
		return -1
	}
	p := ragel.CompileFoldedLiteral(needle)
	if !p.Canonical() {
		return -1
	}
	return p.Index(b)
}

func fastSeekTokenAnyFold(b []byte, needle string) int {
	if len(b) < len(needle) {
		return -1
	}
	return ragel.CompileFoldedLiteral(needle).Index(b)
}

func containsMIMEFoldASCII(b []byte, needle string) bool {
	return fastSeekLowerNeedle(b, needle) >= 0
}
