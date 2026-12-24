package secvec

import (
	"bytes"
	"encoding/binary"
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

// Token and header character sets.
var (
	wordDelimiters            = headerDelimiters(" \t")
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

// firstByteSpan checks eight candidate starts at a time. A borrow can
// mark later lanes too. Little-endian order keeps the first hit exact.
// Only lowercase ASCII letters admit the optional case bit.
func firstByteSpan(b []byte, ch, fold byte) int {
	const ones = 0x0101010101010101
	key, lower := uint64(ch)*ones, uint64(fold)*ones
	i := 0
	for i <= len(b)-8 {
		diff := (binary.LittleEndian.Uint64(b[i:i+8]) | lower) ^ key
		if hits := (diff - ones) &^ diff & (0x80 * ones); hits != 0 {
			return i + bits.TrailingZeros64(hits)/8
		}
		i += 8
	}
	for ; i < len(b); i++ {
		if b[i]|fold == ch {
			return i
		}
	}
	return -1
}

// foldedPairStart skips whole groups of impossible starts. The two
// overlapping words cover the first and second byte at eight successive
// positions. Only ASCII letters admit the upper-case alternative.
// A hit is always checked by the literal matcher, including the tail.
func foldedPairStart(b []byte, a, z byte) int {
	const ones = 0x0101010101010101
	var ma, mz uint64
	if 'a' <= a && a <= 'z' {
		ma = ones * 32
	}
	if 'a' <= z && z <= 'z' {
		mz = ones * 32
	}
	ka, kz := ones*uint64(a), ones*uint64(z)
	i := 0
	for i+9 <= len(b) {
		x := binary.LittleEndian.Uint64(b[i : i+8])
		y := binary.LittleEndian.Uint64(b[i+1 : i+9])
		diff := ((x | ma) ^ ka) | ((y | mz) ^ kz)
		if hits := (diff - ones) &^ diff & (ones * 128); hits != 0 {
			return i + bits.TrailingZeros64(hits)/8
		}
		i += 8
	}
	return i
}

func fastFindByte(b []byte, ch byte) int {
	return bytes.IndexByte(b, ch)
}

func fastFindLastByte(b []byte, ch byte) int {
	return bytes.LastIndexByte(b, ch)
}

// fastSeekLowerNeedle locates the first ASCII case-insensitive occurrence of a
// lowercase ASCII needle in b (matching asciiLowerLUT[b[k]] == needle[k]).
func fastSeekLowerNeedle(b []byte, needle string) int {
	n := len(needle)
	if n == 0 || len(b) < n {
		return -1
	}
	for k := 0; k < n; k++ {
		if needle[k] >= 'A' && needle[k] <= 'Z' {
			return -1
		}
	}
	return fastSeekFoldedVerified(b, needle)
}

// fastSeekTokenAnyFold locates the first ASCII case-insensitive occurrence of
// needle in b without heap allocation, folding both b and needle.
func fastSeekTokenAnyFold(b []byte, needle string) int {
	n := len(needle)
	if n == 0 || len(b) < n {
		return -1
	}
	return fastSeekFoldedVerified(b, needle)
}

func fastSeekFoldedVerified(b []byte, needle string) int {
	n := len(needle)
	c0 := asciiLowerLUT[needle[0]]
	if n == 1 {
		if 'a' <= c0 && c0 <= 'z' {
			return firstByteSpan(b, c0, 0x20)
		}
		return bytes.IndexByte(b, c0)
	}
	c1 := asciiLowerLUT[needle[1]]
	limit := len(b) - n
	if c0 < 'a' || c0 > 'z' {
		for i := 0; i <= limit; {
			rel := bytes.IndexByte(b[i:limit+1], c0)
			if rel < 0 {
				return -1
			}
			i += rel
			if asciiLowerLUT[b[i+1]] == c1 {
				match := true
				for j := 2; j < n; j++ {
					if asciiLowerLUT[b[i+j]] != asciiLowerLUT[needle[j]] {
						match = false
						break
					}
				}
				if match {
					return i
				}
			}
			i++
		}
		return -1
	}
	for i := 0; i <= limit; {
		if limit+2-i >= 9 {
			i += foldedPairStart(b[i:limit+2], c0, c1)
			if i > limit {
				break
			}
		}
		if asciiLowerLUT[b[i]] == c0 && asciiLowerLUT[b[i+1]] == c1 {
			match := true
			for j := 2; j < n; j++ {
				if asciiLowerLUT[b[i+j]] != asciiLowerLUT[needle[j]] {
					match = false
					break
				}
			}
			if match {
				return i
			}
		}
		i++
	}
	return -1
}
