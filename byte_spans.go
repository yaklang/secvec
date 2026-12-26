package secvec

import (
	"bytes"
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/asciispan"
)

func newSegmentSpans() [16]*asciispan.Table {
	var tables [16]*asciispan.Table
	for _, stop := range [...]segmentFlags{segmentPlainStop, segmentQuoteStop, segmentLineStop, segmentBlockStop, segmentLongPlainStop, segmentLongQuoteStop} {
		var class [256]uint16
		for b, f := range segmentByte {
			class[b] = uint16(f)
			if f&stop != 0 {
				class[b] |= asciispan.Stop
			}
		}
		tables[bits.TrailingZeros16(uint16(stop))] = asciispan.New(class)
	}
	return tables
}

var segmentSpans = newSegmentSpans()

func scanSegmentSpan(raw []byte, i int, stop, flags segmentFlags) (int, segmentFlags) {
	n, seen := segmentSpans[bits.TrailingZeros16(uint16(stop))].Scan(raw[i:])
	return i + n, flags | segmentFlags(seen)
}

func headerDelimiters(chars string) *asciispan.Table {
	var class [256]uint16
	for i := 0; i < len(chars); i++ {
		class[chars[i]] = asciispan.Stop
	}
	return asciispan.New(class)
}

const headerValueBytes = "<>'\"`${}()\\|%@"

// Token and header character sets.
var (
	wordDelimiters      = headerDelimiters(" \t")
	authorityDelimiters = headerDelimiters(" \t\r\n'\"<>`${};|\\@%?#")
)

// After crossing the target, delimiters can also trigger statement
// boundaries. At depth zero the relaxed boundary additionally admits
// spaces. The hard-cut byte always stays with the segmenter.
func extendedSegmentSpan(delimiters string, plain bool) *asciispan.Table {
	var class [256]uint16
	for b, f := range segmentByte {
		class[b] = uint16(f)
		if plain && f&segmentLongPlainStop != 0 {
			class[b] |= asciispan.Stop
		}
	}
	for i := 0; i < len(delimiters); i++ {
		class[delimiters[i]] |= asciispan.Stop
	}
	return asciispan.New(class)
}

var (
	statementSpan    = extendedSegmentSpan(";,", true)
	relaxedSpan      = extendedSegmentSpan(";, ", true)
	lineCommentSpan  = extendedSegmentSpan("\n", false)
	blockCommentSpan = extendedSegmentSpan("\n*", false)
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
