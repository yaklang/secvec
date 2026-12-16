package secvec

import (
	"math/bits"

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

var jsonSpan = func() *asciispan.Table {
	var class [256]uint16
	for b, f := range segmentByte {
		class[b] = uint16(f)
		if b == '"' || b == '\\' || b < 32 || b >= 128 {
			class[b] = asciispan.Stop
		}
	}
	return asciispan.New(class)
}()

// URL form fields substitute spaces for '+'. Carry the substitution
// separately so it cannot leak into the interpreted alphabet.
var querySpan = func() *asciispan.Table {
	var class [256]uint16
	for b, f := range segmentByte {
		class[b] = uint16(f)
	}
	class['&'] = asciispan.Stop
	class['+'] = uint16(segmentByte[' '] | segmentPlus)
	return asciispan.New(class)
}()

func headerDelimiters(chars string) *asciispan.Table {
	var class [256]uint16
	for i := 0; i < len(chars); i++ {
		class[chars[i]] = asciispan.Stop
	}
	return asciispan.New(class)
}

// Header character sets.
var (
	hostDelimiters            = headerDelimiters("'\"${}<>;/\\@")
	headerValueDelimiters     = headerDelimiters("<>'\"`${}()\\|%@")
	headerStatementDelimiters = headerDelimiters("<>'\"`${}();|\\%@")
	headerQuotedDelimiters    = headerDelimiters("<>'`${}()\\|%@")
	authorityDelimiters       = headerDelimiters(" \t\r\n'\"<>`${};|\\@%?#")
	headerParameterDelimiters = headerDelimiters("<>'\"`${}();|\\=%@")
	keyDelimiters             = headerDelimiters("<>'\"`${}();|\\")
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
