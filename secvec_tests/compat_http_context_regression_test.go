//go:build minirehs_regions

package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
)

func TestVerifiedReadRequiresSelectionCoverage(t *testing.T) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Selection.MinK, cfg.Selection.MaxK, cfg.Selection.ExpandAt = 1, 1, 0
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	raw := []byte("GET /catalog?size=large&color=navy&item=book HTTP/1.1\r\nHost: shop.test\r\n\r\n")
	r, err := d.DetectInto(raw, cfg, nil, &w)
	if err != nil || !r.Regions.SelectionCapped || !r.Incomplete || !r.Regions.Stats.VerifiedBusinessRead() || r.Regions.VerifiedBusinessRead() {
		t.Fatalf("err=%v capped=%t incomplete=%t verified=%t", err, r.Regions.SelectionCapped, r.Incomplete, r.Regions.VerifiedBusinessRead())
	}
	exchange, err := d.AnalyzeExchangeInto(raw, nil, cfg, nil, &w)
	if err != nil || exchange.VerifiedRead || exchange.Request.Coverage.Issues&secvec.HTTPSelectionLimit == 0 {
		t.Fatalf("err=%v coverage=%+v verified=%t", err, exchange.Request.Coverage, exchange.VerifiedRead)
	}
}
