//go:build minirehs_regions

package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/httpplan"
)

// A physical reference is interpreted while its header is framed. After
// scanning the field, receiveField settles without rawSlices access.
func TestReferenceColumnDischargesWithoutRawVisit(t *testing.T) {
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	var w HTTPRegionWorkspace
	defer w.Close()
	const first = "GET /welcome HTTP/1.1\r\nHost: example.invalid\r\n"
	if _, err = d.DetectInto([]byte(first+"\r\n"), cfg, nil, &w); err != nil {
		t.Fatal(err)
	}
	arrivals, resolved := 0, 0
	receive := w.receiveFn
	w.receiveFn = func(o ragel.RegionOutput) {
		i := o.Index()
		if w.frame.batch.slots[i].name == "referer" {
			arrivals++
			col := w.views.headerReference(&w.views.fields[i])
			if col == nil || col.role != httpplan.HeaderReferer || col.end-col.start != o.Width() || col.start != len(first)+len("Referer: ") {
				t.Fatalf("wrong source at slot %d", i)
			}
			old := w.frame.batch.rawSlices[i]
			w.frame.batch.rawSlices[i] = nil
			receive(o)
			w.frame.batch.rawSlices[i] = old
			if w.batchStart == i+1 && w.sparseActive && w.admitRegion(o).Stage == fielddecision.FieldInspect {
				var demand fieldProjectionDemand
				demand.step.Stage = fielddecision.FieldInspect
				if w.admitReference(o, &demand) {
					resolved++
				}
			}
			return
		}
		receive(o)
	}
	for _, suffix := range []string{"resources/docs", "products/green", "resources/docs"} {
		msg := []byte(first + "Referer: https://docs.example.com/" + suffix + " \t\r\n\r\n")
		if _, err := d.DetectInto(msg, cfg, nil, &w); err != nil {
			t.Fatal(err)
		}
	}
	// Verify directly via BeginOptionsOutputs + admitReference with rawSlices cleared.
	for _, p := range []*ragel.Program{w.engine.prog, w.engine.prog.PureGoView()} {
		sc, err := p.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		msg := []byte("https://docs.example.com/resources/docs")
		if err = sc.BeginOptionsOutputs(0, ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true}, ragel.RegionLimits{}, func(o ragel.RegionOutput) {
			w.resetPostC99Cache(0)
			var demand fieldProjectionDemand
			demand.step = w.admitRegion(o)
			if w.admitReference(o, &demand) {
				resolved++
			}
		}); err != nil {
			t.Fatal(err)
		}
		_ = sc.SelectEdges(wordEdges)
		w.views.fields = append(w.views.fields[:0], httpFieldMeta{headerRef: 1, nameBinding: bindingReady})
		w.frame.batch.slots = append(w.frame.batch.slots[:0], httpParamRef{loc: LocHeader, name: "referer", value: string(msg)})
		w.frame.batch.rawSlices = [][]byte{nil}
		if _, err = sc.Push(0, msg); err != nil {
			t.Fatal(err)
		}
		if _, err = sc.Finish(); err != nil {
			t.Fatal(err)
		}
	}
	if arrivals != 3 || resolved != 5 {
		t.Fatalf("arrivals %d resolved %d", arrivals, resolved)
	}
}
