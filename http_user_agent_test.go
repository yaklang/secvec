//go:build minirehs_regions

package secvec

import (
	"reflect"
	"strings"
	"testing"
)

func compareHeaderCache(t *testing.T, d *HTTPDetector, cfg HTTPMultiConfig, ref, cached *HTTPRegionWorkspace, raw []byte) {
	t.Helper()
	a, ta, err := d.DetectTraceInto(raw, cfg, nil, ref, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, tb, err := d.DetectTraceInto(raw, cfg, nil, cached, nil)
	if err != nil || !reflect.DeepEqual(a, b) || !reflect.DeepEqual(ta, tb) || ref.global != cached.global {
		t.Fatalf("header reuse changed detection or projection (len=%d): %v", len(raw), err)
	}
}

func TestHeaderCacheDeferredSketch(t *testing.T) {
	_, cfg, cached := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	var ref, small HTTPRegionWorkspace
	defer ref.Close()
	defer small.Close()
	for _, w := range []*HTTPRegionWorkspace{cached, &small} {
		if err := w.SetHeaderCache(1); err != nil {
			t.Fatal(err)
		}
	}
	const agent = "Browser/10.2 (Example Desktop) Render/4.21"
	for _, ua := range []string{agent, agent + strings.Repeat(" Render/4.21", 22)} {
		// Populate the cache from a field that can lose the Top-K
		// competition. Its prefix must survive reuse of the scanner lane.
		end := " HTTP/1.1\r\nHost: example.test\r\nUser-Agent: " + ua + "\r\n\r\n"
		many := []byte("GET /docs?" + strings.Repeat("x=red.blue&v=12&", 12) + "last=4" + end)
		few := []byte("GET /docs" + end)
		compareHeaderCache(t, d, cfg, &ref, cached, many)
		if cached.deferRawSketch != ref.deferRawSketch {
			t.Error("header cache changed sketch scheduling for unrelated fields")
		}
		compareHeaderCache(t, d, cfg, &ref, &small, few)
		got, want := &cached.headers.entries[0], &small.headers.entries[0]
		if got.length != len(ua) || want.length != len(ua) || got.prefix != want.prefix {
			t.Fatalf("cached prefix differs from immediate projection (length %d, stored %d/%d)", len(ua), got.length, want.length)
		}
		_, hits, _ := cached.HeaderCacheStats()
		compareHeaderCache(t, d, cfg, &ref, cached, few)
		compareHeaderCache(t, d, cfg, &ref, cached, many)
		if _, after, _ := cached.HeaderCacheStats(); after != hits+2 {
			t.Fatalf("expected two warm hits, got %d", after-hits)
		}
	}
}
