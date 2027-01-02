package plans

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// Collect segment facts in one pass. Repeated pluses can delimit an
// embedded expression, but a plus in a path is still a literal byte.
const (
	PathNonDigit = 1 << iota
	PathNonHex
	PathSpecial
	PathHigh
	PathPercent
	PathPlus
	// The extra tag controls only construction of the lowercase template.
	PathNeedsFold = 1 << 8
	PathB64Upper  = 1 << 9
	PathB64Lower  = 1 << 10
	PathDot       = 1 << 11
	PathColon     = 1 << 12
)

func RequestPath() *ragel.PathPlan { return requestPath }

var requestPath = func() *ragel.PathPlan {
	var classes [256]uint16
	for i := range classes {
		c := byte(i)
		if c < '0' || c > '9' {
			classes[i] |= PathNonDigit
		}
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			classes[i] |= PathNonHex
		}
		if c >= 'A' && c <= 'Z' {
			classes[i] |= PathNeedsFold
		}
		if c >= 'G' && c <= 'Z' {
			classes[i] |= PathB64Upper
		}
		if c >= 'g' && c <= 'z' {
			classes[i] |= PathB64Lower
		}
		if c >= 0x80 {
			classes[i] |= PathHigh
		}
	}
	for _, c := range []byte("'\"<>()${};|%") {
		classes[c] |= PathSpecial
	}
	classes['%'] |= PathPercent
	classes['+'] |= PathPlus
	classes['.'] |= PathDot
	classes[':'] |= PathColon
	p, err := ragel.CompilePathSchema(ragel.PathSchema{
		Segment: vecplan.SegmentSchema(), Tags: classes, TrackTags: PathDot, Count: '+', Whole: vecplan.WholePathMask(), Window: 256,
		CountBits: [2]uint64{1 << vecplan.PathHidden, 1 << vecplan.PathKnownDir}, UUID: true, Base64: true,
	})
	if err != nil {
		panic(err)
	}
	return p
}()
