//go:build minirehs_regions

package secvec

import (
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestHTTPSelectionProbeIsolation(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	var ref HTTPRegionWorkspace
	defer ref.Close()
	raw := []byte("GET /?z=12&x=37&y=1234567&n=23 HTTP/1.1\r\nCookie: a=77; b=3\r\n\r\n")
	cfg.Ranker = nil
	a, err := d.DetectInto(raw, cfg, nil, &ref)
	if err != nil {
		t.Fatal(err)
	}
	// A cap of one in the probe must not turn the request into a review.
	for _, order := range []HTTPSelectionOrder{HTTPSelectionLength, HTTPSelectionWindow} {
		seen := false
		err = w.SetSelectionProbe(&HTTPSelectionProbe{Order: order, Selection: ragel.RegionSelection{MaxK: 1}, Visit: func(x HTTPSelectionSample) {
			if len(x.Fields) != 1 || x.Fields[0].Index != 2 || !x.SelectionCapped || x.Deselected != 5 || x.Fields[0].Name != "" {
				t.Fatal("alternative value selection", x.Deselected, x.SelectionCapped, len(x.Fields))
			}
			seen = true
			x.Fields[0].Vector[DimHTTPParamRisk] = 1
		}})
		if err != nil {
			t.Fatal(err)
		}
		b, err := d.DetectInto(raw, cfg, nil, w)
		if err != nil || !seen || !reflect.DeepEqual(a, b) {
			t.Fatal("alternate selection changed the detector", err)
		}
	}
	cfg.DisableWindows = true
	if _, err = d.DetectInto(raw, cfg, nil, w); err == nil {
		t.Fatal("window policy without syntax windows")
	}
	prev := w.probe
	for _, o := range []HTTPSelectionProbe{
		{Selection: cfg.Selection},
		{Order: 77, Selection: cfg.Selection, Visit: func(HTTPSelectionSample) {}},
		{Visit: func(HTTPSelectionSample) {}},
		{Selection: ragel.RegionSelection{MaxK: 257}, Visit: func(HTTPSelectionSample) {}},
		{Selection: ragel.RegionSelection{MinK: 2, MaxK: 1}, Visit: func(HTTPSelectionSample) {}},
	} {
		if w.SetSelectionProbe(&o) == nil || w.probe != prev {
			t.Fatal("invalid options accepted or changed live state")
		}
	}
}
