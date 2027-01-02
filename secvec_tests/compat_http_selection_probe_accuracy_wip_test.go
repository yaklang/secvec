//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"reflect"
	"slices"
	"testing"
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

func TestHTTPSelectionProbeIsolation(t *testing.T) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	var ref secvec.HTTPRegionWorkspace
	defer ref.Close()
	raw := []byte("GET /?z=12&x=37&y=1234567&n=23 HTTP/1.1\r\nCookie: a=77; b=3\r\n\r\n")
	cfg.Ranker = nil
	a, err := d.DetectInto(raw, cfg, nil, &ref)
	if err != nil {
		t.Fatal(err)
	}
	// A cap of one in the probe must not turn the request into a review.
	var observed int
	for _, order := range []secvec.HTTPSelectionOrder{secvec.HTTPSelectionLength, secvec.HTTPSelectionWindow} {
		seen := false
		err = w.SetSelectionProbe(&secvec.HTTPSelectionProbe{Order: order, Selection: ragel.RegionSelection{MaxK: 1}, Visit: func(x secvec.HTTPSelectionSample) {
			if len(x.Fields) != 1 || x.Fields[0].Index != 2 || !x.SelectionCapped || x.Deselected != 5 || x.Fields[0].Name != "" {
				t.Fatal("alternative value selection", x.Deselected, x.SelectionCapped, len(x.Fields))
			}
			seen = true
			if order == secvec.HTTPSelectionWindow {
				observed++
			}
			x.Fields[0].Vector[secvec.DimHTTPParamRisk] = 1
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
	// The last window observer must continue to deliver its result after
	// each rejected update. Exercise it, including its original closure.
	cfg.DisableWindows = false

	for _, o := range []secvec.HTTPSelectionProbe{
		{Selection: cfg.Selection},
		{Order: 77, Selection: cfg.Selection, Visit: func(secvec.HTTPSelectionSample) {}},
		{Visit: func(secvec.HTTPSelectionSample) {}},
		{Selection: ragel.RegionSelection{MaxK: 257}, Visit: func(secvec.HTTPSelectionSample) {}},
		{Selection: ragel.RegionSelection{MinK: 2, MaxK: 1}, Visit: func(secvec.HTTPSelectionSample) {}},
	} {
		if w.SetSelectionProbe(&o) == nil {
			t.Fatal("invalid options accepted")
		}
		before := observed
		got, err := d.DetectInto(raw, cfg, nil, w)
		if err != nil || observed != before+1 || !reflect.DeepEqual(got, a) {
			t.Fatal("invalid update changed live state", err)
		}
	}
}
