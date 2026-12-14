//go:build minirehs_regions

package secvec

import (
	"fmt"
	"testing"
)

func BenchmarkHTTPMulti(b *testing.B) {
	cfg, err := DefaultHTTPMultiConfig()
	if err != nil {
		b.Fatal(err)
	}
	m, err := DefaultHTTPMultiModel()
	if err != nil {
		b.Fatal(err)
	}
	for _, n := range []int{5, 24, 64, 128} {
		req := regionCookieRequest(n)
		b.Run(fmt.Sprintf("N%d", n), func(b *testing.B) {
			var w HTTPRegionWorkspace
			defer w.Close()
			run := func() {
				result, e := m.AnalyzeInto(req, cfg, &w)
				if e != nil || result.Regions.Stats.InputFields != n {
					b.Fatal(e, n)
				}
				regionBenchmarkHit = result.Prediction.IsAttack
			}
			run()
			b.SetBytes(int64(len(req)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				run()
			}
		})
	}
}
