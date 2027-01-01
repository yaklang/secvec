//go:build minirehs_regions

package secvec_tests

import (
	"fmt"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

// BenchmarkHTTPInline measures a serial worker with ordinary text, JSON
// fields and percent-encoded values. Bytes include the HTTP framing.
func BenchmarkHTTPInline(b *testing.B) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		b.Fatal(err)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		b.Fatal(err)
	}
	for _, item := range []struct {
		name, media, body string
		fields            int
	}{
		// Single-pass FieldSession counts Target + Host + body/form/JSON keys & values:
		// form256: Target(1) + Host(1) + FormName(1) + FormValue(1) = 4
		// json4K: Target(1) + Host(1) + key("items")(1) + 84*(3 keys + 3 values)(504) = 507
		// text64K: Target(1) + Host(1) + Body(1) = 3
		{"form256", "application/x-www-form-urlencoded", "message=" + strings.Repeat("find%20the%20nearest%20store%2E", 8), 4},
		{"json4K", "application/json", `{"items":[` + strings.Repeat(`{"quantity":2,"color":"light blue","sku":"a1b2"},`, 84) + `{}]}`, 507},
		{"text64K", "text/plain", strings.Repeat("sample line of plain text data. ", 2048), 3},
	} {
		b.Run(item.name, func(b *testing.B) {
			raw := []byte(fmt.Sprintf("POST /v1/items HTTP/1.1\r\nHost: shop.example\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", item.media, len(item.body), item.body))
			var w secvec.HTTPRegionWorkspace
			defer w.Close()
			r, e := d.DetectInto(raw, cfg, nil, &w)
			if e != nil || r.Incomplete || r.Regions.Refocused != 0 || r.Regions.Stats.InputFields != item.fields || r.Regions.Stats.PayloadBytes == 0 {
				b.Fatal("incomplete fixture", r.Regions.Stats, e)
			}
			b.SetBytes(int64(len(raw)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				result, err := d.DetectInto(raw, cfg, nil, &w)
				if err != nil || result.Incomplete {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			throughput := float64(b.N) / b.Elapsed().Seconds()
			b.ReportMetric(throughput, "req/s")
			b.ReportMetric(throughput*8*float64(len(raw))/1e6, "Mbit/s")
		})
	}
}
