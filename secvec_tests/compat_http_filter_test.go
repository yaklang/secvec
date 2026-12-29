//go:build minirehs_regions

package secvec_tests

import (
	"fmt"
	"testing"

	"github.com/yaklang/secvec"
)

func TestHTTPFilterWorkers(t *testing.T) {
	_, cfg := multiDefaults(t)
	f, e := secvec.DefaultHTTPFilter()
	if e != nil {
		t.Fatal(e)
	}
	raw := regionCookieRequest(5)
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	for _, input := range [][]byte{raw, []byte("GET /shop HTTP/1.1\r\nCookie: x=onload=done\r\n\r\n")} {
		if n := testing.AllocsPerRun(50, func() {
			if _, err := f.FilterInto(input, cfg, nil, &w); err != nil {
				t.Fatal(err)
			}
		}); n != 0 {
			t.Fatalf("warm allocations %v", n)
		}
	}
	for i := 0; i < 4; i++ {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			var worker secvec.HTTPRegionWorkspace
			defer worker.Close()
			for j := 0; j < 20; j++ {
				got, err := f.FilterInto(raw, cfg, nil, &worker)
				if err != nil || got.Incomplete || got.Regions.Stats.InputFields != 5 || got.Regions.Refocused != 0 {
					t.Fatal("worker drift", err)
				}
			}
		})
	}
}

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
