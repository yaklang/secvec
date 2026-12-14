//go:build minirehs_regions

package secvec

import (
	"fmt"
	"testing"
	"time"
)

func BenchmarkHTTPEdge(b *testing.B) {
	e := testEdge(b, "benchmark")
	f := prepareEdge(b, e, EdgeIncremental, 1)
	publishEdge(b, e, f)
	plain := []byte("GET /products?sku=123&theme=green HTTP/1.1\r\nHost: control.invalid\r\nCookie: theme=light; ui=compact\r\n\r\n")
	for _, s := range []struct {
		name    string
		raw     []byte
		capture bool
	}{
		{"ordinary", plain, false}, {"matched", f.raw, false}, {"capture", f.raw, true},
	} {
		b.Run(s.name, func(b *testing.B) {
			var w HTTPRegionWorkspace
			defer w.Close()
			if err := w.SetEdgeSampleLimit(4); err != nil {
				b.Fatal(err)
			}
			for i := 0; i < 10; i++ {
				if _, _, err := e.CaptureInto(s.raw, nil, &w); err != nil {
					b.Fatal(err)
				}
			}
			b.SetBytes(int64(len(s.raw)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				var a HTTPEdgeResult
				var err error
				if s.capture {
					a, _, err = e.CaptureInto(s.raw, nil, &w)
				} else {
					a, err = e.DetectInto(s.raw, nil, &w)
				}
				if err != nil || a.Resolved != (s.name != "ordinary") {
					b.Fatal("unexpected decision", err)
				}
			}
		})
	}
	b.Run("observe", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if n, err := f.l.Observe(f.first); err != nil || n != 1 {
				b.Fatal("observe", err)
			}
		}
	})
	b.Run("feedback-duplicate", func(b *testing.B) {
		v := controlFeedback(0)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if f.l.Feedback(f.first, v) != ErrEdgeDuplicate {
				b.Fatal("duplicate")
			}
		}
	})
	b.Run("freeze", func(b *testing.B) {
		expires := time.Now().Add(time.Hour)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if m, err := f.l.Train(EdgeIncremental, uint64(i+1), expires); err != nil || m.Rules() != 1 {
				b.Fatal("freeze", err)
			}
		}
	})
	b.Run("checkpoint", func(b *testing.B) {
		data, _, err := e.Seal()
		if err != nil {
			b.Fatal(err)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, _, err = e.Seal(); err != nil {
				b.Fatal(err)
			}
		}
		b.ReportMetric(float64(len(data)), "bytes/image")
	})
	b.Run("switch", func(b *testing.B) {
		// Use identical prevalidated rules to isolate the atomic promotion.
		// Staging and actual shadow hits are measured by the traffic harness.
		staged := &edgeShadow{model: f.approval.model}
		staged.hits.Add(1)
		initial := &edgeState{shadow: staged, floor: 1}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			e.state.Store(initial)
			if err := e.Promote(1); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func TestEdgeDistribution(t *testing.T) {
	e := testEdge(t, "drift")
	l, _ := e.NewLearner(EdgeLimits{})
	var w HTTPRegionWorkspace
	defer w.Close()
	if err := w.SetEdgeSampleLimit(8); err != nil {
		t.Fatal(err)
	}
	capture := func(q string) (EdgeObservation, int) {
		t.Helper()
		r, o, err := e.CaptureInto([]byte("GET /find?"+q+" HTTP/1.1\r\nHost: control.invalid\r\n\r\n"), nil, &w)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < o.Fields(); i++ {
			pos, _ := o.Position(i)
			name := ""
			if pos < len(r.Base.Regions.Fields) {
				name = r.Base.Regions.Fields[pos].Name
			} else {
				name = r.Sampled[pos-len(r.Base.Regions.Fields)].Name
			}
			if name == "q" {
				return o, i
			}
		}
		t.Fatal("missing field")
		return o, -1
	}
	for j := 0; j < 8; j++ {
		o, _ := capture("q=fixture" + fmt.Sprint(10000+j*1000+17*j*j))
		if err := l.Feedback(o, controlFeedback(j)); err != nil && err != ErrEdgeDuplicate {
			t.Fatal(err)
		}
	}
	o, i := capture("q=a%20short%20label")
	_, known, err := l.Distribution(o, i)
	if err != nil || known.Count == 0 || !known.NewEncoding || known.NewPeerSet {
		t.Fatal(known, err)
	}
	if _, err = l.Observe(o); err != nil {
		t.Fatal(err)
	}
	seen, again, err := l.Distribution(o, i)
	if err != nil || seen.NewEncoding || known != again {
		t.Fatal("untrusted traffic changed trusted distribution")
	}
}
