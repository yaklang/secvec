//go:build minirehs_regions

package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
)

func TestIslandDeliveryIsolation(t *testing.T) {
	var o islandObserver
	for _, mode := range []morpheme.InputMode{morpheme.ModeQuery, morpheme.ModeForm, morpheme.ModeJSON, morpheme.ModeHTTPField} {
		ok := o.read([]byte("invoice(total,price)"), mode)
		if ok.Status.IsIncomplete() || ok.EffectiveTotalAtoms() == 0 {
			t.Fatalf("missing control for mode %d", mode)
		}
		missing := o.captureIslands(ragel.RegionProducts{}, mode, morpheme.FieldSelection{})
		if missing == nil || !missing.Status.IsIncomplete() || missing.EffectiveTotalAtoms() != 0 || len(missing.EffectiveIslands()) != 0 || missing.EffectiveFragments() != 0 {
			t.Fatalf("mode %d inherited a previous delivery", mode)
		}
		next := o.read([]byte("sample"), mode)
		if next.Status.IsIncomplete() || next.EffectiveTotalAtoms() != 1 {
			t.Fatalf("mode %d did not recover", mode)
		}
	}
}
