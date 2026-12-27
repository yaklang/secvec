//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/httpplan"
	"testing"
)

// A physical reference is interpreted while its header is framed. After
// scanning the field, remove the input capability before calling SecVec.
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
	receive, visit := w.receive, w.visit
	arrivals, resolved := 0, 0
	w.receive = func(o ragel.RegionOutput) ragel.RegionDemand {
		i := o.Index()
		if w.frame.batch.slots[i].name != "referer" {
			return receive(o)
		}
		arrivals++
		col := w.views.headerReference(&w.views.fields[i])
		if col == nil || col.role != httpplan.HeaderReferer || col.end-col.start != o.Width() || col.start != len(first)+len("Referer: ") {
			t.Fatalf("wrong source at slot %d", i)
		}
		old := w.frame.batch.rawSlices[i]
		w.frame.batch.rawSlices[i] = nil
		v := receive(o)
		w.frame.batch.rawSlices[i] = old
		if v == ragel.RegionResolved {
			resolved++
		}
		return v
	}
	w.visit = func(i int, v []byte, s *ragel.Scratch) {
		if w.frame.batch.slots[i].name == "referer" {
			t.Fatal("structural reference reached old callback")
		}
		visit(i, v, s)
	}
	for _, suffix := range []string{"resources/docs", "products/green", "resources/docs"} {
		msg := []byte(first + "Referer: https://docs.example.com/" + suffix + " \t\r\n\r\n")
		if _, err := d.DetectInto(msg, cfg, nil, &w); err != nil {
			t.Fatal(err)
		}
	}
	if arrivals != 3 || resolved != 3 {
		t.Fatalf("arrivals %d resolved %d", arrivals, resolved)
	}
}
