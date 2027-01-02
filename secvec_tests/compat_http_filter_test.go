//go:build minirehs_regions

package secvec_tests

import (
	"fmt"
	"testing"

	"github.com/yaklang/secvec"
)

func BenchmarkHTTPFilterCookies(b *testing.B) {
	m, cfg := multiDefaults(b)
	f, e := secvec.DefaultHTTPFilter()
	if e != nil {
		b.Fatal(e)
	}
	for _, n := range []int{5, 32} {
		raw := regionCookieRequest(n)
		for _, mode := range []string{"Inspect", "Filter"} {
			b.Run(fmt.Sprintf("%s/%d", mode, n), func(b *testing.B) {
				var w secvec.HTTPRegionWorkspace
				defer w.Close()
				run := func() {
					var err error
					if mode == "Inspect" {
						_, err = m.InspectInto(raw, cfg, nil, &w)
					} else {
						_, err = f.FilterInto(raw, cfg, nil, &w)
					}
					if err != nil {
						b.Fatal(err)
					}
				}
				run()
				b.SetBytes(int64(len(raw)))
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					run()
				}
			})
		}
	}
}
