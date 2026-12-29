//go:build minirehs_regions

package secvec

import (
	"testing"
)

func screenBody(t *testing.T, cfg HTTPMultiConfig, w *HTTPRegionWorkspace, headers string, body []byte, want HTTPScanIssue) HTTPDetection {
	t.Helper()
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	raw := append([]byte("POST /check HTTP/1.1\r\n"+headers+"\r\n"), body...)
	r, err := d.DetectInto(raw, cfg, nil, w)
	if err != nil || r.Regions.CoverageIssues() != want || r.Incomplete != (want != 0) || r.Regions.Stats.Incomplete != (want&^HTTPSelectionLimit != 0) ||
		r.Incomplete && (!r.Alert && !r.Review || r.Resolution != 0) || r.Alert && r.Review || r.Regions.Refocused != 0 {
		t.Fatalf("header %q bytes=%d want=%x issues=%x alert=%t review=%t incomplete=%t err=%v", headers, len(body), want, r.Regions.CoverageIssues(), r.Alert, r.Review, r.Incomplete, err)
	}
	return r
}

func FuzzHTTPRecordReserve(f *testing.F) {
	f.Add([]byte("first=one+two&second=three&last=four"), uint8(9), true)
	f.Add([]byte(`{"a":["red","orange","yellow"],"key":"ab%20cd"}`), uint8(8), false)
	f.Add([]byte(`{"b":"oversized","b":"x","bad":`), uint8(3), false)
	f.Fuzz(func(t *testing.T, body []byte, size uint8, form bool) {
		if len(body) == 0 || len(body) > 4096 {
			return
		}
		n := int(size) + 1
		const upper = 512
		ct := "application/json"
		if form {
			ct = "application/x-www-form-urlencoded"
		}
		r := httpRegionBudget{screen: true, recordReserve: true, maxFields: 32, maxBytes: n, decodeBytes: n, bulkLimit: upper}
		pb := httpParamBatch{regions: &r, views: &httpParamViews{}}
		pb.init()
		defer func() {
			if pb.wire.scratch != nil {
				pb.wire.scratch.Close()
			}
		}()
		extractBodyParams2x(body, body, body, string(body), ct, []byte(ct), &pb, new(httpTokenSketch), 8192)
		pb.flushIdentifiers()
		var sum int
		for _, field := range pb.rawSlices {
			if len(field) > n {
				t.Fatal("aggregate budget expanded an individual field")
			}
			sum += len(field)
		}
		if sum != r.used || sum > r.maxBytes || r.maxBytes > upper || len(body) > upper && r.maxBytes != n ||
			r.decodeBytes != n || len(pb.slots) > r.maxFields || len(pb.rawSlices) != len(pb.slots) ||
			pb.stats.Incomplete != (pb.stats.Issues != 0) || pb.stats.OmittedFields > 0 && !pb.stats.Incomplete {
			t.Fatal("record admission accounting", r.used, sum, len(pb.slots), pb.stats)
		}
	})
}

func FuzzHTTPTransportCoverage(f *testing.F) {
	for _, seed := range []string{"0\r\n\r\n", "2;ok\r\nAB\r\n0\r\nX-Key: blue\r\n\r\n", "zz", "7fffffffffffffff\r\n", "abc\r\n"} {
		f.Add([]byte(seed), uint16(4))
	}
	f.Fuzz(func(t *testing.T, b []byte, budget uint16) {
		n := 1 + int(budget)
		opts := httpRegionBudget{screen: true, maxFields: 64, maxBytes: n, decodeBytes: n}
		pb := httpParamBatch{regions: &opts}
		pb.init()
		dec, _, ok := readHTTPChunks(b, n, &pb)
		if len(dec) > n || pb.stats.Incomplete != (pb.stats.Issues != 0) || !ok && !pb.stats.Incomplete {
			t.Fatal("chunk decode budget or status")
		}
		for _, ct := range []string{"utf-7", "utf-16le", "utf-16be"} {
			d, changed, _ := normalizeBodyCharsetEvasion(b, ct, n)
			if changed && len(d) > n {
				t.Fatal("charset decode budget")
			}
		}
	})
}
