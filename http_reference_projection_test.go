//go:build minirehs_regions

package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// A physical reference is interpreted while its header is framed. After
// the field commits, resolution must not depend on a raw slot.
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
	receive := w.emitFn
	w.emitFn = func(r *FieldResult) {
		if r.Identity.Part != plans.FlowHeaderValue || r.Identity.Property.Role != plans.HeaderReferer {
			receive(r)
			return
		}
		arrivals++
		f := *&r.Facts
		i := len(w.frame.batch.slots)
		receive(r)
		if f.RawStart != len(first)+len("Referer: ") || f.RawEnd-f.RawStart != f.Raw.Bytes || r.Identity.Discontinuous || f.Status != 0 {
			t.Errorf("wrong physical reference [%d,%d) width=%d status=%v", f.RawStart, f.RawEnd, f.Raw.Bytes, f.Status)
			return
		}
		if len(w.frame.batch.slots) != i+1 || len(w.views.fields) <= i || len(w.frame.batch.slots[i].value) != f.Raw.Bytes {
			t.Errorf("no committed reference at slot %d", i)
			return
		}
		old := w.frame.batch.slots[i]
		w.frame.batch.slots[i] = httpParamRef{}
		defer func() { w.frame.batch.slots[i] = old }()
		col := w.views.headerReference(&w.views.fields[i])
		if col == nil || col.role != plans.HeaderReferer || col.start != f.RawStart || col.end != f.RawEnd {
			t.Errorf("missing or misplaced reference at slot %d", i)
			return
		}
		if col.literal(ragel.ViewProfile{Width: f.Raw.Bytes, Mask: f.Raw.Mask}) {
			resolved++
		}
	}
	for _, suffix := range []string{"resources/docs", "products/green", "resources/docs"} {
		msg := []byte(first + "Referer: https://docs.example.com/" + suffix + " \t\r\n\r\n")
		if _, err := d.DetectInto(msg, cfg, nil, &w); err != nil {
			t.Fatal(err)
		}
	}
	// The standalone plan supplies the same reference and envelope without
	// a detector, retained slot, or access to the input after commit.
	prog, err := compiledFieldObservations()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []*ragel.Program{prog, prog.PureGoView()} {
		sc, err := p.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		msg := []byte("https://docs.example.com/resources/docs")
		if err = sc.BeginOptionsOutputs(0, ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true}, ragel.RegionLimits{}, func(o ragel.RegionOutput) {
			point, known := destinationSyntax.Projection(o, ragel.TrackRaw)
			profile, available := o.Facts().Profile(ragel.TrackRaw)
			edges, bound := o.Facts().Envelope(ragel.TrackRaw)
			if !known || !available || !bound || profile.Width != o.Width() || o.Index() != 0 {
				t.Fatalf("incomplete reference facts: %t, %t, %t", known, available, bound)
			}
			col := referenceColumn{source: point.Facts, role: plans.HeaderReferer, end: o.Width(), last: edges.LastByte}
			if col.literal(profile) {
				resolved++
			}
		}); err != nil {
			t.Fatal(err)
		}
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
