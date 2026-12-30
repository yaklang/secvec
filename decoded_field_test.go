package secvec

import (
	"fmt"

	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestPercentLayerGhostParity(t *testing.T) {
	e := getRulesEngine()
	sc, err := e.prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	for _, limit := range []int{8, 8192} {
		opts := ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true, MaxDecodeBytes: limit}
		for b := 0; b < 256; b++ {
			for _, format := range []string{"u%%20abc%%%02X%%2Fnotes", "u%%25%02X%%2580", "u%%u01%02X%%20abc", "u%%20\\u01%02X%%20", "u%%20&#3%02d;", "u%%20%%%02X%%80"} {
				raw := []byte(fmt.Sprintf(format, b))
				if _, err := e.prog.ScanStream(raw, 0, opts, sc); err != nil {
					t.Fatal(err)
				}
				got, ok := inspectGhostBitsWithStats(raw, false, true, &sc.Stats)
				want, has := inspectGhostBitsMasked(raw, false, true, sc.Stats.RawByteMask, len(raw))
				if got != want || ok != has {
					t.Fatalf("limit %d input %q: statistics changed the witness", limit, raw)
				}
			}
		}
	}
}
