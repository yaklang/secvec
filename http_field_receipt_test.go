//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"testing"
)

// Deliberately omit the lane, the submitted input, and even the value.
// A position below the selection cut still receives its view provenance.
func TestFieldReceiptWithoutSubmission(t *testing.T) {
	var w HTTPRegionWorkspace
	w.initExecution(2)
	w.frame.batch.slots = []httpParamRef{{loc: LocQuery}, {loc: LocBody}}
	w.views.fields = make([]httpFieldMeta, 2)
	w.context.screen = true
	w.budget.decodeBytes = 9
	w.receipt = fieldReceipt{
		width: 10, health: ragel.RegionHealth{Width: 10, URLBytes: 3, Percent: true, Decoded: true},
		hasRelation: true, relation: ragel.ViewRelation{PercentSigns: 2, URLBytes: 3, Depth: 1, Shared: 3, Union: 4, Active: true},
		activity: ragel.RegionActivity{Decoded: true, Morpheme: true, Layers: 1, RawHits: 4, DecodedHits: 3},
	}
	w.registerField(0)
	a, x := &w.views.fields[0], &w.execution[0]
	if !a.truncated || a.invalidEscapes != .5 || a.agreement != .75 || a.layers != 1 || !x.Minirehs || !x.Morpheme || x.RawHits != 4 || x.NormHits != 3 || x.Route != "stream" {
		t.Fatal("evidence or limit omitted")
	}
	w.receipt.bind(ragel.RegionOutput{}, true)
	w.registerField(1)
	if b := &w.views.fields[1]; b.layers != 0 || b.truncated || b.invalidEscapes != 0 || b.agreement != 0 || w.execution[1].Morpheme {
		t.Fatal("record crossed field boundary")
	}
}
