//go:build minirehs_regions

package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestDetachedRankingTickets(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, w := screenWorker(t)
	for _, dense := range []bool{true, false} {
		cfg.DisableSparseActive = dense
		for _, tc := range []struct {
			value     string
			recovered int
		}{{"frame(size(width))", 0}, {"price(item", 1}, {"blue%20green", 0}} {
			raw := []byte("GET /?note=" + tc.value + " HTTP/1.1\r\nHost: example.test\r\n\r\n")
			calls := 0
			w.dispatchFn = func(out ragel.RegionOutput) {
				if out.Meta().Origin.Owns(raw[11 : 11+len(tc.value)]) {
					calls++
				}
				w.dispatchRegionOutput(out)
			}
			r, err := d.DetectInto(raw, cfg, nil, w)
			x := w.ProjectionStats()
			if err != nil || r.Alert || r.Incomplete || calls != 0 || x.Fields != 1 || x.Bytes != len(tc.value) || x.Recovered != tc.recovered {
				t.Fatalf("dense=%t n=%d err=%v calls=%d stats=%+v alert=%t", dense, len(tc.value), err, calls, x, r.Alert)
			}
		}
		w.dispatchFn = nil
		if _, err := d.DetectInto([]byte("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"), cfg, nil, w); err != nil || w.ProjectionStats() != (ProjectionStats{}) {
			t.Fatalf("stale counts for empty request %v %+v", err, w.ProjectionStats())
		}
	}
}
