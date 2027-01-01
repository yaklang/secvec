//go:build minirehs_regions

package secvec_tests

import (
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

func compareHeaderCache(t *testing.T, d *secvec.HTTPDetector, cfg secvec.HTTPMultiConfig, ref, cached *secvec.HTTPRegionWorkspace, raw []byte) {
	t.Helper()
	a, ta, err := d.DetectTraceInto(raw, cfg, nil, ref, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, tb, err := d.DetectTraceInto(raw, cfg, nil, cached, nil)
	if err != nil || !reflect.DeepEqual(a, b) || !reflect.DeepEqual(ta, tb) || ref.GlobalProjection() != cached.GlobalProjection() {
		t.Fatalf("header reuse changed detection or projection (len=%d): %v", len(raw), err)
	}
}

func FuzzHeaderCacheParity(f *testing.F) {
	f.Add("Client/8.0 (Example)", uint8(1))
	f.Add("utf-8, unicode-1-1-utf-8;q=0.8", uint8(31))
	f.Add("check.oastify.com", uint8(3))
	f.Add("Example/4.0 (%20Encoded)", uint8(5))
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, value string, i uint8) {
		if len(value) > 550 {
			return
		}
		_, cfg, w := screenWorker(t)
		var ref secvec.HTTPRegionWorkspace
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
