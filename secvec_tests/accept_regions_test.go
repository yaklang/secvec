//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/secvec"
	"testing"
)

func TestAcceptRegionReuse(t *testing.T) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	var trace []secvec.HTTPFieldTrace
	for i, tc := range acceptFixtureRows() {
		req := []byte("GET /items HTTP/1.1\r\nHost: example.invalid\r\n" + tc.lines + "\r\n\r\n")
		_, fields, err := d.DetectTraceInto(req, cfg, nil, &w, trace)
		if err != nil {
			t.Fatal(err)
		}
		seen := 0
		for _, f := range fields {
			if f.Location == secvec.LocHeader && f.Name == "accept" && f.Component != "name" {
				seen++
				if f.Bytes != len(tc.want) {
					t.Fatalf("case %d: %s length %d, want %d", i, f.Component, f.Bytes, len(tc.want))
				}
			}
		}
		if seen > 1 || (seen == 0) != (tc.want == "") {
			t.Fatal(i, seen)
		}
		trace = fields[:0]
	}
}
