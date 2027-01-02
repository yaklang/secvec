//go:build minirehs_regions

package secvec_tests

import (
	"context"
	"strconv"
	"testing"

	"github.com/yaklang/secvec"
)

var benchmarkBusinessMatch secvec.HTTPBusinessMatch

func BenchmarkHTTPBusinessClassify(b *testing.B) {
	o := businessExample(b, businessRequest(`{"metric":"visits","value":23,"event":"batch","timestamp":345}`))
	for _, n := range []int{1, 4, 10, 12, 64, 127, 256} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			v := businessProjection(b, &o, secvec.BusinessFieldView)
			centers := make([]businessCenterFixture, n)
			for j := range centers {
				centers[j] = businessCenterFixture{label: strconv.Itoa(j), vector: v, groups: 3, cohesion: 1}
			}
			m := businessFixture(b, businessMagic, secvec.HTTPBusinessOptions{MaxCenters: 1, MinGroups: 2, MinSimilarity: .1, MinMargin: .02}, centers)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				benchmarkBusinessMatch = m.Classify(&o)
			}
		})
	}
}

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
