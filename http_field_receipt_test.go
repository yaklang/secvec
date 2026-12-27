//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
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

func TestMarkerLayoutFromOutput(t *testing.T) {
	engine := getRulesEngine()
	for _, p := range []*ragel.Program{engine.prog, engine.prog.PureGoView()} {
		r, err := p.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		tests := []struct {
			wire      string
			container uint8
			want      bool
		}{
			{"abc\x00", httpOpaque, true}, {"a\x00bc", httpOpaque, false},
			{"\x00\x00\x00!", httpRPC, true}, {"\x00\x00\x00=", httpRPC, false},
			{"\x00\x00\x00!", httpOpaque, false}, {"abc\x00\x00", httpOpaque, false},
			{"\x01", httpRPC, true}, {"\x01", httpOpaque, false},
		}
		called := 0
		if err := r.Begin(0, ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, ragel.RegionLimits{}, func(int, []byte, *ragel.Scratch) { t.Fatal("layout requested raw input") }); err != nil {
			t.Fatal(err)
		}
		if err := r.ResolveFields(func(o ragel.RegionOutput) ragel.RegionDemand {
			i := o.Index()
			want := tests[i]
			var r fieldReceipt
			r.bind(o, false)
			meta := httpFieldMeta{component: httpValueOnly, container: want.container, rpcField: want.container == httpRPC}
			n := o.Width()
			if got := r.layout.marker(i, 0, n, n, &meta); (got == i+1) != want.want {
				t.Fatalf("column %d marker %d", i, got)
			}
			meta.truncated = true
			if r.layout.marker(i, 0, n, n, &meta) != 0 {
				t.Fatal("partial layout certified")
			}
			called++
			return ragel.RegionResolved
		}); err != nil {
			t.Fatal(err)
		}
		if err := r.SelectShortLayout(fieldplan.ShortLayout()); err != nil {
			t.Fatal(err)
		}
		for i, q := range tests {
			if _, err := r.Push(i, []byte(q.wire)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := r.Finish(); err != nil || called != len(tests) {
			t.Fatal(called, err)
		}
		r.Close()
	}
}
