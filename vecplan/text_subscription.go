//go:build minirehs_regions

package vecplan

import "github.com/yaklang/minirehs/ragel"

// TextClasses projects the same immutable grammar used for a standalone
// field onto both complete columns of the shared request program.
func TextClasses(p *ragel.TextPlan) *ragel.TextSubscription {
	q, err := p.Subscribe(ragel.TrackMaskRaw | ragel.TrackMaskDecoded)
	if err != nil {
		panic(err)
	}
	return q
}
