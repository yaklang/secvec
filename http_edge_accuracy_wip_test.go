//go:build minirehs_regions && secvec_accuracy_wip

package secvec

import (
	"bytes"
	"reflect"
	"testing"
)

func TestEdgeServingKeepsDetector(t *testing.T) {
	e := testEdge(t, "service")
	f := prepareEdge(t, e, EdgeProfile, 1)
	var w, base HTTPRegionWorkspace
	defer w.Close()
	defer base.Close()
	if err := e.Stage(f.approval); err != nil {
		t.Fatal(err)
	}
	if r, err := e.DetectInto(f.raw, nil, &w); err != nil || !r.ShadowResolved || r.Resolved || !r.Review() {
		t.Fatal("shadow changed serving", err)
	}
	if e.Promote(1) != nil {
		t.Fatal("promotion failed")
	}
	for _, mode := range []ContentMode{ContentOff, ContentDetailed, ContentCompact, ContentOff} {
		if err := w.SetContentMode(mode); err != nil {
			t.Fatal(err)
		}
		for i, raw := range [][]byte{
			f.raw, bytes.Replace(f.raw, []byte("/prefs"), []byte("/other"), 1),
			bytes.Replace(f.raw, []byte("document"), []byte("password"), 1),
			bytes.Replace(f.raw, []byte("document"), []byte("redirect"), 1),
			bytes.Replace(f.raw, []byte("/prefs"), []byte("/prefs?x=a%00b"), 1),
			bytes.Replace(f.raw, []byte("/prefs"), []byte("/prefs?extra=onload=ready"), 1),
			f.raw[:len(f.raw)-2], []byte(edgeAlert), []byte("GET / HTTP/1.1\r\nHost: control.invalid\r\n\r\n"),
		} {
			want, err := e.detector.DetectInto(raw, e.cfg, nil, &base)
			if err != nil {
				t.Fatal(err)
			}
			got, err := e.DetectInto(raw, nil, &w)
			if err != nil || !reflect.DeepEqual(got.Base, want) || got.Resolved != (i == 0) || got.Review() != (want.Review && i != 0) {
				t.Fatal("serving difference", mode, i, err, got.Resolved, got.Base.Outcome)
			}
			b, o, err := e.CaptureInto(raw, nil, &w)
			if err != nil || !reflect.DeepEqual(b.Base, want) || b.Resolved != got.Resolved || w.content.mode != mode || b.Resolved && !o.Eligible() {
				t.Fatal("sampled difference", mode, i, err)
			}
		}
	}
	if _, _, err := e.CaptureInto(nil, nil, &w); err == nil || w.content.mode != ContentOff || w.values.edge {
		t.Fatal("capture error leaked state")
	}
}

func TestEdgeSampleDoesNotChangeK(t *testing.T) {
	e := testEdge(t, "service")
	f := prepareEdge(t, e, EdgeProfile, 1)
	publishEdge(t, e, f)
	var w, all, ref HTTPRegionWorkspace
	defer w.Close()
	defer all.Close()
	defer ref.Close()
	if w.SetEdgeSampleLimit(257) == nil || w.SetEdgeSampleLimit(-1) == nil {
		t.Fatal("unbounded sample")
	}
	if err := all.SetContentMode(ContentCompact); err != nil {
		t.Fatal(err)
	}
	cfg := e.cfg
	cfg.Selection.MinK = cfg.Selection.MaxK
	data := [][]byte{
		[]byte("GET /catalog?a=one&b=dog&c=another%20plain%20label&price=125&set=a5b&code=blue&num=2 HTTP/1.1\r\nHost: control.invalid\r\nCookie: theme=light; ui=hello; version=2\r\n\r\n"),
		[]byte("GET /catalog?title=first&title=second&item=yellow&item=2&description=onload=ready HTTP/1.1\r\nHost: control.invalid\r\n\r\n"),
		f.raw, []byte(edgeAlert),
	}
	for _, limit := range []int{8, 1, 256, 0} {
		if err := w.SetEdgeSampleLimit(limit); err != nil {
			t.Fatal(err)
		}
		for j, raw := range data {
			expected, err := e.DetectInto(raw, nil, &ref)
			if err != nil {
				t.Fatal(err)
			}
			full, err := e.detector.DetectInto(raw, cfg, nil, &all)
			if err != nil {
				t.Fatal(err)
			}
			r, o, err := e.CaptureInto(raw, nil, &w)
			if err != nil || !reflect.DeepEqual(r.Base, expected.Base) || r.Resolved != expected.Resolved || len(r.Sampled) > limit {
				t.Fatal("capture changed K or decision", limit, j, err)
			}
			if j == 0 && limit >= 8 && len(r.Sampled) == 0 {
				t.Fatal("expected additional sample")
			}
			used := map[int]bool{}
			for _, a := range r.Base.Regions.Fields {
				used[a.Index] = true
			}
			for n, p := range r.Sampled {
				if p.Index >= limit || used[p.Index] {
					t.Fatal("duplicate or out of range")
				}
				used[p.Index] = true
				match := false
				for i, q := range full.Regions.Fields {
					if q.Index != p.Index {
						continue
					}
					c, ok := all.RegionContent(i)
					match = ok && c == w.sampling.slots[n].content && q.Vector == p.Vector && q.Name == p.Name
				}
				if !match {
					t.Fatal("mismatched sampled content", n, limit, j)
				}
			}
			for i := 0; i < o.Fields(); i++ {
				k, ok := o.Position(i)
				if !ok || k >= len(r.Base.Regions.Fields)+len(r.Sampled) {
					t.Fatal("missing observed position")
				}
			}
			if got, err := e.DetectInto(raw, nil, &w); err != nil || len(got.Sampled) != 0 || len(w.sampling.out) != 0 {
				t.Fatal("stale diagnostic sample")
			}
		}
	}
}
