//go:build minirehs_regions

package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
)

func screenBody(t *testing.T, cfg secvec.HTTPMultiConfig, w *secvec.HTTPRegionWorkspace, headers string, body []byte, want secvec.HTTPScanIssue) secvec.HTTPDetection {
	t.Helper()
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	raw := append([]byte("POST /check HTTP/1.1\r\n"+headers+"\r\n"), body...)
	r, err := d.DetectInto(raw, cfg, nil, w)
	if err != nil || r.Regions.CoverageIssues() != want || r.Incomplete != (want != 0) || r.Regions.Stats.Incomplete != (want&^secvec.HTTPSelectionLimit != 0) ||
		r.Incomplete && (!r.Alert && !r.Review || r.Resolution != 0) || r.Alert && r.Review || r.Regions.Refocused != 0 {
		t.Fatalf("header %q bytes=%d want=%x issues=%x alert=%t review=%t incomplete=%t err=%v", headers, len(body), want, r.Regions.CoverageIssues(), r.Alert, r.Review, r.Incomplete, err)
	}
	return r
}

func FuzzHTTPTransportCoverage(f *testing.F) {
	for _, seed := range []string{"0\r\n\r\n", "2;ok\r\nAB\r\n0\r\nX-Key: blue\r\n\r\n", "zz", "7fffffffffffffff\r\n", "abc\r\n"} {
		f.Add([]byte(seed), uint16(4))
	}
	f.Fuzz(func(t *testing.T, b []byte, budget uint16) {
		n := 1 + int(budget)
		r := secvec.ObserveHTTPChunks(b, n, 64)
		dec, ok := r.Prefix, r.Available
		if len(dec) > n || r.Stats.Incomplete != (r.Stats.Issues != 0) || !ok && !r.Stats.Incomplete {
			t.Fatal("chunk decode budget or status")
		}
		for _, ct := range []string{"utf-7", "utf-16le", "utf-16be"} {
			d, changed, _ := secvec.ProjectHTTPText(plans.CharsetOptions{Transcode: secvec.TranscodeHTTPText, Limit: n}.Read(b, ct))
			if changed && len(d) > n {
				t.Fatal("charset decode budget")
			}
		}
	})
}
