//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

func TestScreenReportQueryBoundaries(t *testing.T) {
	f, cfg, w := screenWorker(t)
	text := "SELECT sku, price FROM shop_products WHERE available = false ORDER BY inserted_at ASC"
	q := strings.ReplaceAll(url.QueryEscape(text), "+", "%20")
	run := func(query string) secvec.HTTPFilterResult {
		r, e := f.ScreenInto([]byte("GET /reports?"+query+" HTTP/1.1\r\n\r\n"), cfg, nil, w)
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	for _, input := range []string{"draft=" + q, q + "=off"} {
		r := run(input)
		if r.Alert || r.Review || r.Incomplete || !r.BaseAlert || r.Resolution != secvec.HTTPResolvedReportQuery {
			t.Fatal("expected a contextual resolution", r.BaseAlert, r.Alert, r.Review, r.Incomplete, r.Resolution)
		}
	}
	for _, input := range []string{"draft=" + q + "&next=check.oastify.com", "draft=" + q + "&x=a%00b", q + "=check.oastify.com"} {
		r := run(input)
		if !r.Alert || r.Resolution != 0 {
			t.Fatal("independent evidence lost", r.Signals, r.Resolution)
		}
	}
	for _, suffix := range []string{"%20%2F%2Areview%2A%2F", "%20%2D%2D", "%3B", "%2520"} {
		if run("draft="+q+suffix).Resolution == secvec.HTTPResolvedReportQuery {
			t.Fatal("lossy normalization resolved", suffix)
		}
	}
	cfg.Limits.MaxRegions = 1
	if r := run("draft=" + q + "&extra=0"); !r.Incomplete || r.Resolution != 0 || !(r.Alert || r.Review) {
		t.Fatal("incomplete report passed", r.Regions.Stats)
	}
}
