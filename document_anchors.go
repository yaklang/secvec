package secvec

import (
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
)

const docAnchored = docDelimited | docRule | docAction | docBlock | docKey | docTime | docLevel

// IDs and case policy are shared by the HTTP gate and standalone payload
// projection. Only the latter can have an independently selected window.
var documentAnchors, independentDocumentHead = func() (*ragel.AnchorPlan, *ragel.AnchorHead) {
	var entries []ragel.Anchor
	add := func(group documentDemand, strings ...string) {
		for _, s := range strings {
			entries = append(entries, ragel.Anchor{Mode: ragel.PrefixTrimSOI, FoldASCII: true, Bit: uint8(bits.TrailingZeros16(uint16(group))), Text: s})
		}
	}
	add(docDelimited, "m/")
	add(docRule, "rule ")
	add(docAction, "secrule ", "secaction ")
	add(docBlock, "alert ", "drop ", "pass ", "reject ")
	add(docKey, yamlRuleKeyPrefixes[:]...)
	add(docTime, "ts=20", "time=")
	add(docLevel, "level=")
	p, err := ragel.CompileAnchors(ragel.TrackMaskRaw|ragel.TrackMaskDecoded, entries...)
	if err != nil {
		panic(err)
	}
	head, err := p.CompileHead(ragel.PrefixTrimSOI)
	if err != nil {
		panic(err)
	}
	return p, head
}()

func (need documentDemand) anchored(track ragel.LiteralProjection) (match, known bool) {
	bits, ok := track.Anchors(documentAnchors)
	return documentDemand(bits)&need != 0, ok
}

func (need documentDemand) atOrigin(sc *ragel.Scratch, decoded bool, data []byte, start int) bool {
	if sc != nil {
		tr := ragel.TrackRaw
		if decoded {
			tr = ragel.TrackDecoded
		}
		if ok, known := need.anchored(sc.ProjectLiterals(tr, len(data))); known {
			return ok
		}
	}
	return documentDemand(independentDocumentHead.Read(data[start:]))&need != 0
}

func (need documentDemand) atOriginCtx(ctx *ragel.ActionCtx, start int) bool {
	if sc := ctx.Scratch(); sc != nil {
		if ok, known := need.anchored(sc.ProjectLiterals(ctx.Track(), ctx.TrackLen())); known {
			return ok
		}
	}
	return documentDemand(independentDocumentHead.ReadTrackFrom(ctx, start))&need != 0
}
