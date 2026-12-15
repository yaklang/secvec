//go:build minirehs_regions

package secvec

import (
	"reflect"
	"slices"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestHTTPSelectionProbePool(t *testing.T) {
	_, cfg := multiDefaults(t)
	var work, ref, alt HTTPRegionWorkspace
	defer work.Close()
	defer ref.Close()
	defer alt.Close()
	for _, selection := range []ragel.RegionSelection{cfg.Selection, {MaxK: 1}, {MinK: 3, MaxK: 7, ExpandAt: .02}} {
		other := cfg
		other.Selection = selection
		var sample HTTPSelectionSample
		calls := 0
		opt := HTTPSelectionProbe{Selection: selection, Visit: func(p HTTPSelectionSample) {
			calls++
			sample = p
			sample.Fields = slices.Clone(p.Fields)
			clear(p.Fields)
			clear(p.Vector[:])
		}}
		if err := work.SetSelectionProbe(&opt); err != nil {
			t.Fatal(err)
		}
		opt.Visit = nil
		for _, raw := range [][]byte{
			regionCookieRequest(97),
			[]byte("GET /browse?x=one&x=two&q=a+b&page=3 HTTP/1.1\r\nCookie: lang=en; region=global\r\n\r\n"),
			[]byte("POST /roles HTTP/1.1\r\nContent-Type: application/json\r\n\r\n" + `{"id":1,"id":"update","event":"check","name":"A","next":"V"}`),
			[]byte("GET / HTTP/1.1\r\n\r\n"),
		} {
			before := calls
			a, err := EmbedHTTPMultiInto(raw, cfg, &work)
			if err != nil || calls != before+1 {
				t.Fatal("missing selection", err, calls)
			}
			b, err := EmbedHTTPMultiInto(raw, cfg, &ref)
			if err != nil || !reflect.DeepEqual(a, b) {
				t.Fatal("changed primary result or scan counts", err)
			}
			c, err := EmbedHTTPMultiInto(raw, other, &alt)
			if err != nil || c.Vector != sample.Vector || len(c.Regions.Fields) != len(sample.Fields) ||
				sample.Deselected != c.Regions.Deselected || sample.MaxDeselected != c.Regions.MaxDeselected || sample.SelectionCapped != c.Regions.SelectionCapped {
				t.Fatal("probe disagrees with independent pooling", selection, err, len(c.Regions.Fields), len(sample.Fields))
			}
			for i, want := range c.Regions.Fields {
				want.Name = ""
				if want != sample.Fields[i] {
					t.Fatal("field, slot, window or key leak", i)
				}
			}
			if len(work.probe.slots) > selection.MaxK {
				t.Fatal("value storage grew with N")
			}
		}
		old := calls
		if err := work.SetSelectionProbe(nil); err != nil {
			t.Fatal(err)
		}
		if _, err := EmbedHTTPMultiInto(regionCookieRequest(2), cfg, &work); err != nil || calls != old || work.probe != nil {
			t.Fatal("probe not disabled", err)
		}
	}
}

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

func BenchmarkHTTPSelectionProbe(b *testing.B) {
	m, cfg := multiDefaults(b)
	for _, name := range []string{"off", "window"} {
		b.Run(name, func(b *testing.B) {
			var w HTTPRegionWorkspace
			defer w.Close()
			raw := regionCookieRequest(64)
			if name == "window" {
				if err := w.SetSelectionProbe(&HTTPSelectionProbe{Order: HTTPSelectionWindow, Selection: cfg.Selection, Visit: func(s HTTPSelectionSample) {
					if len(s.Fields) > cfg.Selection.MaxK {
						b.Fatal("probe cap")
					}
				}}); err != nil {
					b.Fatal(err)
				}
			}
			if _, err := m.AnalyzeInto(raw, cfg, &w); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.SetBytes(int64(len(raw)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := m.AnalyzeInto(raw, cfg, &w); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
