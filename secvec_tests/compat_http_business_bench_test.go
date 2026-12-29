//go:build minirehs_regions

package secvec_tests

import (
	"context"
	"testing"

	"github.com/yaklang/secvec"
)

func BenchmarkHTTPBusinessWorker(b *testing.B) {
	d, cfg := businessWorker(b)
	plan, err := secvec.NewHTTPPlan(secvec.HTTPWorkerConfig{
		Version: 1, Detector: d, Multi: cfg, Representation: secvec.HTTPWire1, MaxRequestBytes: 1 << 20, RecycleBytes: 256 << 10,
	})
	if err != nil {
		b.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"search", businessQuery("q=music&limit=25")},
		{"items", businessRequest(`{"items":[{"sku":"AB","qty":12},{"sku":"CD","qty":17}]}`)},
		{"operation", businessRequest(`{"query":"query ListItems { items { name price } }","operationName":"ListItems"}`)},
	} {
		b.Run(tc.name, func(b *testing.B) {
			ctx := context.Background()
			opts := secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete}
			for _, biz := range []bool{false, true} {
				b.Run(map[bool]string{false: "inspect", true: "observe"}[biz], func(b *testing.B) {
					var worker secvec.HTTPWorker
					defer worker.Close()
					run := func() error {
						if biz {
							_, _, err := worker.InspectBusiness(ctx, plan, tc.raw, opts)
							return err
						}
						_, err := worker.Inspect(ctx, plan, tc.raw, opts)
						return err
					}
					if err := run(); err != nil {
						b.Fatal(err)
					}
					b.ReportAllocs()
					b.SetBytes(int64(len(tc.raw)))
					b.ResetTimer()
					for i := 0; i < b.N; i++ {
						if err := run(); err != nil {
							b.Fatal(err)
						}
					}
				})
			}
		})
	}
}
