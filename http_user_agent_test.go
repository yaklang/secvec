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
