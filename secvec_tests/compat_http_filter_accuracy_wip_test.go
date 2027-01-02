//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"fmt"
	"github.com/yaklang/secvec"
	"testing"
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
