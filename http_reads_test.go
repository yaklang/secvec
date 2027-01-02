//go:build minirehs_regions

package secvec

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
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
