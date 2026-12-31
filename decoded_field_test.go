package secvec

import (
	"fmt"

	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestPercentLayerGhostParity(t *testing.T) {
	// The independent raw declaration has no inline decoder. Its narrowing
	// evidence must agree with a stream running either decode budget.
	rawOnly := contractActions(t, true, ragel.StreamOptions{NarrowingText: ghostNarrowText, NarrowingMask: ghostNarrowMask, CollectMorphology: true})
	for _, limit := range []int{8, 8192} {
		opts := ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true, MaxDecodeBytes: limit, NarrowingText: ghostNarrowText, NarrowingMask: ghostNarrowMask}
		stream := contractActions(t, false, opts)
		for b := 0; b < 256; b++ {
			for _, format := range []string{"u%%20abc%%%02X%%2Fnotes", "u%%25%02X%%2580", "u%%u01%02X%%20abc", "u%%20\\u01%02X%%20", "u%%20&#3%02d;", "u%%20%%%02X%%80"} {
				raw := []byte(fmt.Sprintf(format, b))
				var observed, direct ragel.NarrowingFacts
				contractScan(t, stream, raw, func(a ragel.FlowActions) { observed = a.Statistics().Narrowing })
				contractScan(t, rawOnly, raw, func(a ragel.FlowActions) { direct = a.Statistics().Narrowing })
				got, ok := evaluateGhostNarrowing(observed, false, true)
				want, has := evaluateGhostNarrowing(direct, false, true)
				if observed != direct || got != want || ok != has {
					t.Fatalf("limit %d input %q: statistics changed the witness", limit, raw)
				}
			}
		}
	}
}
