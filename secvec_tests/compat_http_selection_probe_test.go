//go:build minirehs_regions

package secvec_tests

import (
	"reflect"
	"slices"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestHTTPSelectionProbePool(t *testing.T) {
	_, cfg := multiDefaults(t)
	var work, ref, alt secvec.HTTPRegionWorkspace
	defer work.Close()
	defer ref.Close()
	defer alt.Close()
	for _, selection := range []ragel.RegionSelection{cfg.Selection, {MaxK: 1}, {MinK: 3, MaxK: 7, ExpandAt: .02}} {
		other := cfg
		other.Selection = selection
		var sample secvec.HTTPSelectionSample
		calls := 0
		opt := secvec.HTTPSelectionProbe{Selection: selection, Visit: func(p secvec.HTTPSelectionSample) {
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
			a, err := secvec.EmbedHTTPMultiInto(raw, cfg, &work)
			if err != nil || calls != before+1 {
				t.Fatal("missing selection", err, calls)
			}
			b, err := secvec.EmbedHTTPMultiInto(raw, cfg, &ref)
			if err != nil || !reflect.DeepEqual(a, b) {
				t.Fatal("changed primary result or scan counts", err)
			}
			c, err := secvec.EmbedHTTPMultiInto(raw, other, &alt)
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
			if work.TraceState().ProbeSlots > selection.MaxK {
				t.Fatal("value storage grew with N")
			}
		}
		old := calls
		if err := work.SetSelectionProbe(nil); err != nil {
			t.Fatal(err)
		}
		if _, err := secvec.EmbedHTTPMultiInto(regionCookieRequest(2), cfg, &work); err != nil || calls != old || work.TraceState().Probe {
			t.Fatal("probe not disabled", err)
		}
	}
}

func BenchmarkHTTPSelectionProbe(b *testing.B) {
	m, cfg := multiDefaults(b)
	for _, name := range []string{"off", "window"} {
		b.Run(name, func(b *testing.B) {
			var w secvec.HTTPRegionWorkspace
			defer w.Close()
			raw := regionCookieRequest(64)
			if name == "window" {
				if err := w.SetSelectionProbe(&secvec.HTTPSelectionProbe{Order: secvec.HTTPSelectionWindow, Selection: cfg.Selection, Visit: func(s secvec.HTTPSelectionSample) {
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
