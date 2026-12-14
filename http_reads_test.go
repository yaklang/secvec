//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"net/url"
	"strings"
	"testing"
)

func TestReportQueryState(t *testing.T) {
	e := getRulesEngine()
	const query = "SELECT sku, price FROM products WHERE available = true ORDER BY sku DESC"
	const second = "select item from catalog where code=19 and archived=false order by item, version ASC limit 50"
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		s, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		check := func(x string, kind int32) {
			t.Helper()
			for _, escaped := range []bool{false, true} {
				tr := ragel.TrackRaw
				input := x
				if escaped {
					input = strings.ReplaceAll(url.QueryEscape(x), "+", "%20")
					tr = ragel.TrackDecoded
				}
				if _, err := p.ScanStream([]byte(input), 0, ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, s); err != nil {
					t.Fatal(err)
				}
				got := s.TrackReg(tr, e.regs.reportQuery)
				if !simpleHTTPText(&s.Stats) {
					got = 0
				}
				if got != kind {
					t.Fatalf("query state %d, want %d on %q (%v), normalized %q", got, kind, x, tr, s.NormBytes())
				}
			}
		}
		check(query, reportScalar)
		check(second, reportScalar)
		check(query+"=off", reportKey)
		check(second+".csv", reportFilename)
		if _, err := p.ScanStream([]byte(url.QueryEscape(query)), 0, ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, s); err != nil {
			t.Fatal(err)
		}
		if !s.Stats.QueryPlusDecoded || s.TrackReg(ragel.TrackDecoded, e.regs.reportQuery) != reportScalar || simpleHTTPText(&s.Stats) {
			t.Fatal("inferred form separators cannot prove a literal report")
		}
		for _, x := range []string{
			"prefix " + query, query + " /*note*/", query + "; " + second, query + " --", query + " LIMIT -1", query + ".bin", query + "=custom",
			strings.Replace(query, "sku, price", "*", 1), strings.Replace(query, "sku, price", "count(sku)", 1),
			strings.Replace(query, "available", "1", 1), strings.Replace(query, "true", "true OR active=true", 1),
			strings.Replace(query, "true", "'yes'", 1), strings.Replace(query, "sku DESC", "1 DESC", 1),
			strings.Replace(query, "products", strings.Repeat("a", 64), 1), query + strings.Repeat(" ", 512),
		} {
			check(x, 0)
		}
	}
}

func TestScreenReportQueryBoundaries(t *testing.T) {
	f, cfg, w := screenWorker(t)
	text := "SELECT sku, price FROM shop_products WHERE available = false ORDER BY inserted_at ASC"
	q := strings.ReplaceAll(url.QueryEscape(text), "+", "%20")
	run := func(query string) HTTPFilterResult {
		r, e := f.ScreenInto([]byte("GET /reports?"+query+" HTTP/1.1\r\n\r\n"), cfg, nil, w)
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	for _, input := range []string{"draft=" + q, q + "=off"} {
		r := run(input)
		if r.Alert || r.Review || r.Incomplete || !r.BaseAlert || r.Resolution != HTTPResolvedReportQuery {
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
		if run("draft="+q+suffix).Resolution == HTTPResolvedReportQuery {
			t.Fatal("lossy normalization resolved", suffix)
		}
	}
	cfg.Limits.MaxRegions = 1
	if r := run("draft=" + q + "&extra=0"); !r.Incomplete || r.Resolution != 0 || !(r.Alert || r.Review) {
		t.Fatal("incomplete report passed", r.Regions.Stats)
	}
}
