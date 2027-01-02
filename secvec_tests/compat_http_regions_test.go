//go:build minirehs_regions

package secvec_tests

import (
	"bytes"
	"fmt"

	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func regionTestModel(t testing.TB) *secvec.HTTPParamModel {
	t.Helper()
	model, err := secvec.DefaultHTTPParamModel()
	if err != nil {
		t.Fatal(err)
	}
	return model
}

func selectRegions(t testing.TB, input []byte, cfg secvec.HTTPRegionConfig, workspace *secvec.HTTPRegionWorkspace) secvec.HTTPRegionReport {
	t.Helper()
	r, err := secvec.SelectHTTPRegionsInto(input, cfg, workspace)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func regionCookieRequest(n int) []byte {
	var b bytes.Buffer
	b.WriteString("GET /shop HTTP/1.1\r\nHost: app.test\r\nCookie: ")
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString("; ")
		}
		fmt.Fprintf(&b, "v%03d=%%7B%%22id%%22%%3A%%22%08d%%22%%2C%%22tab%%22%%3A2%%7D", i, i)
	}
	b.WriteString("\r\n\r\n")
	return b.Bytes()
}

func TestHTTPRegionsReuseAllocs(t *testing.T) {
	raw := regionCookieRequest(5)
	cfg := secvec.HTTPRegionConfig{Model: regionTestModel(t), Selection: ragel.RegionSelection{MinK: 2, MaxK: 16, ExpandAt: .05}}
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	run := func() {
		if _, err := secvec.SelectHTTPRegionsInto(raw, cfg, &w); err != nil {
			t.Fatal(err)
		}
	}
	run()
	if a := testing.AllocsPerRun(50, run); a != 0 {
		t.Fatalf("warm worker used %g allocations", a)
	}
}

var regionBenchmarkHit bool

func BenchmarkHTTPRegions(b *testing.B) {
	model := regionTestModel(b)
	for _, n := range []int{5, 24, 64, 128} {
		raw := regionCookieRequest(n)
		for _, mode := range []string{"LegacyAll", "All", "Fixed4", "Adaptive"} {
			b.Run(fmt.Sprintf("N%d/%s", n, mode), func(b *testing.B) {
				cfg := secvec.HTTPRegionConfig{Model: model}
				switch mode {
				case "Fixed4":
					cfg.Selection = ragel.RegionSelection{MaxK: 4}
				case "Adaptive":
					cfg.Selection = ragel.RegionSelection{MinK: 2, MaxK: 16, ExpandAt: .05}
				}
				var old secvec.FlowWorkspace
				var w secvec.HTTPRegionWorkspace
				defer w.Close()
				run := func() {
					if mode == "LegacyAll" {
						_, vs := secvec.DissectHTTPParamsInto(raw, nil, &old)
						for j := range vs {
							regionBenchmarkHit = model.Predict(&vs[j]).IsAttack
						}
						return
					}
					result, err := secvec.SelectHTTPRegionsInto(raw, cfg, &w)
					if err != nil || result.Stats.InputFields != n {
						b.Fatalf("bench scan: %v %+v", err, result.Stats)
					}
					regionBenchmarkHit = result.Fields[0].Prediction.IsAttack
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
