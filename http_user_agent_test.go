//go:build minirehs_regions

package secvec

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestUserAgentCacheParity(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	var ref HTTPRegionWorkspace
	defer ref.Close()
	if w.SetUserAgentCache(-1) == nil || w.SetUserAgentCache(4097) == nil {
		t.Fatal("invalid capacity")
	}
	if err := w.SetUserAgentCache(1); err != nil {
		t.Fatal(err)
	}
	const agent = "Browser/10.2 (Example Desktop) Render/4.21"
	// Mix batched lanes and immediate scalars across the eight-slot boundary.
	compare := func(c HTTPMultiConfig, ua, query, more string) {
		t.Helper()
		raw := []byte("GET /docs?" + query + " HTTP/1.1\r\nHost: example.test\r\nUser-Agent: " + ua + "\r\n" + more + "\r\n")
		a, ta, e := d.DetectTraceInto(raw, c, nil, &ref, nil)
		if e != nil {
			t.Fatal(e)
		}
		b, tb, e := d.DetectTraceInto(raw, c, nil, w, nil)
		if e != nil || !reflect.DeepEqual(a, b) || !reflect.DeepEqual(ta, tb) || ref.global != w.global {
			t.Fatalf("warm detector differed: %v (len=%d)", e, len(raw))
		}
		clear(raw)
	}
	for i := 0; i < 19; i++ {
		query := strings.Repeat("x=red.blue&v=12&", i) + "last=4"
		c := cfg
		c.Selection.MinK, c.Selection.MaxK = 1, 1+i%5
		compare(c, agent, query, "")
	}
	check := func(lookups, hits uint64) {
		t.Helper()
		l, h, b := w.UserAgentCacheStats()
		if l != lookups || h != hits || b != uint64(len(agent))*hits {
			t.Fatalf("lookups %d hits %d bytes %d, want %d/%d", l, h, b, lookups, hits)
		}
	}
	check(19, 18)
	// Forced bucket collisions, peer evidence, duplicates and policy changes
	// cannot reuse another value or a verdict from a different message.
	compare(cfg, agent+"x", "x=1", "")
	compare(cfg, agent, "x=1", "")
	compare(cfg, agent, "x=check.oastify.com", "User-Agent: another.example.test\r\n")
	compare(cfg, agent, "x=2", "Cookie: a=1; b=check.oastify.com\r\n")
	check(23, 20)
	c := cfg
	c.MaxDecodeBytes = 16
	compare(c, agent, "x=3", "")
	c = cfg
	c.Limits.MaxBytes = 12
	compare(c, agent, "x=3", "")
	c = cfg
	c.DisableWindows = true
	compare(c, agent, "x=3", "")
	compare(cfg, strings.Repeat("ab", 257), "x=1", "")
	check(23, 20)
	if err := w.SetUserAgentCache(0); err != nil {
		t.Fatal(err)
	}
	compare(cfg, agent, "x=1", "")
	check(0, 0)
}

func TestUserAgentCacheNoAdmission(t *testing.T) {
	f, cfg, w := screenWorker(t)
	cfg.DisableSparseActive = true
	if err := w.SetUserAgentCache(32); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"Example/2.0 (%20Encoded) Client/4.0", "Example/2.0 (check.oastify.com)", "Example/2.0 (Control\x00Bytes)"} {
		for i := 0; i < 2; i++ {
			r, e := f.ScreenInto([]byte(fmt.Sprintf("GET / HTTP/1.1\r\nUser-Agent: %s\r\n\r\n", value)), cfg, nil, w)
			if e != nil || len(r.Regions.Fields) == 0 {
				t.Fatal(e)
			}
		}
	}
	if l, h, _ := w.UserAgentCacheStats(); l == 0 || h != 0 {
		t.Fatal(l, h)
	}
}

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

func TestHeaderCacheIsolation(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	var ref HTTPRegionWorkspace
	defer ref.Close()
	if w.SetHeaderCache(-1) == nil || w.SetHeaderCache(4097) == nil {
		t.Fatal("invalid capacity")
	}
	const agent = "Browser/1.0 (Client)"
	const charset = "utf-8, unicode-1-1-utf-8;q=0.8"
	const fields = "User-Agent: " + agent + "\r\nAccept-Charset: " + charset + "\r\n"
	const sensitive = "Authorization: " + agent + "\r\nCookie: key=" + agent + "\r\nX-Client: " + agent + "\r\nReferer: " + agent + "\r\n"
	check := func(n, hits, size uint64) {
		t.Helper()
		if l, h, b := w.HeaderCacheStats(); l != n || h != hits || b != size {
			t.Fatalf("got %d/%d/%d, want %d/%d/%d", l, h, b, n, hits, size)
		}
	}
	run := func(s string) {
		t.Helper()
		raw := []byte("GET / HTTP/1.1\r\n" + s + "\r\n")
		compareHeaderCache(t, d, cfg, &ref, w, raw)
		clear(raw)
	}
	for _, entries := range []int{1, 256} {
		if err := w.SetHeaderCache(entries); err != nil {
			t.Fatal(err)
		}
		check(0, 0, 0)
		run(fields)
		run(fields)
		run(sensitive)
		if entries == 1 {
			// One direct-mapped slot. The second lookup cannot overwrite
			// the first field's pending callback, even on the cold pass.
			check(2, 1, uint64(len(agent)))
		} else {
			check(4, 2, uint64(len(agent)+len(charset)))
		}
		for i := 0; i <= 16; i++ {
			cfg.Selection.MinK, cfg.Selection.MaxK = 1, 1+i%6
			run(strings.Repeat("X-Example: release.123\r\n", i) + fields + sensitive + fields)
			run(strings.Repeat(fields, i) + "Cookie: note=check.oastify.com\r\n" + fields)
		}
	}
	if err := w.SetUserAgentCache(2); err != nil {
		t.Fatal(err)
	}
	run(fields)
	check(0, 0, 0)
	if err := w.SetHeaderCache(16); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []ContentMode{ContentCompact, ContentDetailed} {
		if err := w.SetContentMode(mode); err != nil {
			t.Fatal(err)
		}
		run(fields)
		check(0, 0, 0)
	}
	if err := w.SetContentMode(ContentOff); err != nil {
		t.Fatal(err)
	}
	raw := []byte("GET / HTTP/1.1\r\n" + fields + "\r\n")
	if n := testing.AllocsPerRun(50, func() {
		if _, err := d.DetectInto(raw, cfg, nil, w); err != nil {
			t.Fatal(err)
		}
	}); n != 0 {
		t.Fatalf("warm header cache allocated %.1f times per request", n)
	}
	if err := w.SetHeaderCache(0); err != nil {
		t.Fatal(err)
	}
	run(fields)
	check(0, 0, 0)
}

func FuzzHeaderCacheParity(f *testing.F) {
	f.Add("Client/8.0 (Example)", uint8(1))
	f.Add("utf-8, unicode-1-1-utf-8;q=0.8", uint8(31))
	f.Add("check.oastify.com", uint8(3))
	f.Add("Example/4.0 (%20Encoded)", uint8(5))
	d, err := DefaultHTTPDetector()
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, value string, i uint8) {
		if len(value) > 550 {
			return
		}
		_, cfg, w := screenWorker(t)
		var ref HTTPRegionWorkspace
		defer ref.Close()
		if err := w.SetHeaderCache(1 << (i % 6)); err != nil {
			t.Fatal(err)
		}
		raw := []byte("GET / HTTP/1.1\r\nUser-Agent: " + value + "\r\n\r\n")
		compareHeaderCache(t, d, cfg, &ref, w, raw)
		cfg.Selection.MinK, cfg.Selection.MaxK = 1, 1+int(i%6)
		raw = []byte("GET /?q=one.two HTTP/1.1\r\n" + strings.Repeat("X-Test: version.7\r\n", int(i%11)) +
			"Accept-Charset: " + value + "\r\nUser-Agent: Browser/1.0 (Client)\r\nUser-Agent: " + value + "\r\n\r\n")
		for j := 0; j < 2; j++ {
			compareHeaderCache(t, d, cfg, &ref, w, raw)
		}
	})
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
