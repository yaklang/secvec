package vecplan

import (
	"strings"

	"github.com/yaklang/minirehs/ragel"
)

const headingLevels = 6

// The initial delimiter, its separator and the final separator are
// independent outputs on the decoded track. Folded ASCII is sufficient
// for these literals, so existing prefix and terminal machines own them.
var headingHead, headingEnd = func() (*ragel.AnchorPlan, *ragel.Endings) {
	var terms []ragel.Anchor
	for i := 1; i <= headingLevels; i++ {
		s := strings.Repeat("#", i) + " "
		terms = append(terms,
			ragel.Anchor{Text: s, Mode: ragel.PrefixSOI, FoldASCII: true, Bit: uint8(i - 1)},
			ragel.Anchor{Text: s + " ", Mode: ragel.PrefixSOI, FoldASCII: true, Bit: headingLevels})
	}
	head, err := ragel.CompileAnchors(ragel.TrackMaskDecoded, terms...)
	if err != nil {
		panic(err)
	}
	end, err := ragel.CompileEndings(ragel.TrackMaskDecoded, 4, 1<<30, ragel.Anchor{Text: " ", Mode: ragel.PrefixSOI, FoldASCII: true})
	if err != nil {
		panic(err)
	}
	return head, end
}()

func DeclareHeading(b *ragel.Builder) {
	if err := b.ObserveAnchors(headingHead); err != nil {
		panic(err)
	}
	if err := b.ObserveEndings(headingEnd); err != nil {
		panic(err)
	}
}

// HeadingEdges contains only committed evidence. Missing, inactive and
// partial subscriptions cannot establish a well-formed heading.
type HeadingEdges struct {
	Levels            uint8
	ExtraSeparator    bool
	TrailingSeparator bool
}

func CaptureHeading(v ragel.LiteralProjection) (HeadingEdges, bool) {
	jumps, ok := v.Anchors(headingHead)
	last, done := v.Endings(headingEnd)
	if !ok || !done {
		return HeadingEdges{}, false
	}
	return HeadingEdges{Levels: uint8(jumps & (1<<headingLevels - 1)), ExtraSeparator: jumps&(1<<headingLevels) != 0, TrailingSeparator: last != 0}, true
}
