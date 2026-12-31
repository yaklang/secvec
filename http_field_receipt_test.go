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
	var fields [2]httpFieldMeta
	var executions [2]FieldExecution
	input := fieldProvenance{
		width:  10,
		tracks: true, relation: ragel.ViewRelation{PercentSigns: 2, URLBytes: 3, Depth: 1, Shared: 3, Union: 4, Active: true},
		activity: ragel.RegionActivity{Decoded: true, Morpheme: true, Layers: 1, RawHits: 4, DecodedHits: 3},
	}
	a, x := &fields[0], &executions[0]
	input.apply(a, x, 9)
	if !a.truncated || a.invalidEscapes != .5 || a.agreement != .75 || a.layers != 1 || !x.Minirehs || !x.Morpheme || x.RawHits != 4 || x.NormHits != 3 || x.Route != "stream" {
		t.Fatal("evidence or limit omitted")
	}
	input = fieldProvenance{}
	input.apply(&fields[1], &executions[1], 9)
	if b := &fields[1]; b.layers != 0 || b.truncated || b.invalidEscapes != 0 || b.agreement != 0 || executions[1].Morpheme {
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
			f := o.Facts()
			layout, ok := fieldplan.ShortLayout().Capture(f)
			raw, rok := f.Profile(ragel.TrackRaw)
			norm, _ := f.Profile(ragel.TrackDecoded)
			marks, mok := f.Transforms()
			h := o.Meta()
			obs := binaryColumn{layout, raw, norm, marks, ok && rok && mok && h.Base64Len == 0, h.RawChainFree, h.DecodedChainFree}
			meta := httpFieldMeta{component: httpValueOnly, container: want.container, rpcField: want.container == httpRPC}
			n := o.Width()
			if got := obs.committedMarker(i, n, &meta); (got == i+1) != want.want {
				t.Fatalf("column %d marker %d", i, got)
			}
			meta.truncated = true
			if obs.committedMarker(i, n, &meta) != 0 {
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
