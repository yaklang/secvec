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
var (
	querySpan    = newQuerySpan(false)
	queryKeySpan = newQuerySpan(true)
)

func newQuerySpan(key bool) *asciispan.Table {
	var class [256]uint16
	for b, f := range segmentByte {
		class[b] = uint16(f)
	}
	class['&'] = asciispan.Stop
	if key {
		class['='] = asciispan.Stop
	}
	class['+'] = uint16(segmentByte[' '] | segmentPlus)
	return asciispan.New(class)
}

// A quoted assignment must start with "o or %22o, with either case
// of o. A veto starts with +, ( or %28. Include both wire separators
// even though only one is active. Extra hits just end the fast span.
var objectPairs = func() *asciispan.Pairs {
	var rows [256]uint64
	for _, c := range []byte{';', '&', '(', '+'} {
		rows[c] = ^uint64(0)
	}
	rows['"'] = 1<<('o'&63) | 1<<('O'&63)
	rows['2'] = rows['"'] | 1<<('8'&63)
	return asciispan.NewPairs(&rows)
}()

func skipObjectSpan(b []byte, sep byte) int {
	if objectPairs == nil || len(b) <= 32 || sep != ';' && sep != '&' {
		return 0
	}
	n, hits := objectPairs.Scan(b)
	// The first hit (or the end of the last complete block) can
	// be the last digit of %22. Keep two bytes for the scalar parser.
	return max(0, n-32+bits.TrailingZeros32(hits)-2)
}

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
