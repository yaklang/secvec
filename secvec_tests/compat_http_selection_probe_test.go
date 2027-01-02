//go:build minirehs_regions

package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
)

func BenchmarkHTTPSelectionProbe(b *testing.B) {
	m, cfg := multiDefaults(b)
	for _, name := range []string{"off", "window"} {
		b.Run(name, func(b *testing.B) {
			var w secvec.HTTPRegionWorkspace
			defer w.Close()
			raw := regionCookieRequest(64)
			if name == "window" {
				if err := w.SetSelectionProbe(&secvec.HTTPSelectionProbe{Order: secvec.HTTPSelectionWindow, Selection: cfg.Selection, Visit: func(s secvec.HTTPSelectionSample) {
					if len(s.Fields) > cfg.Selection.MaxK {
						b.Fatal("probe cap")
					}
				}}); err != nil {
					b.Fatal(err)
				}
			}
			if _, err := m.AnalyzeInto(raw, cfg, &w); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.SetBytes(int64(len(raw)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := m.AnalyzeInto(raw, cfg, &w); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
