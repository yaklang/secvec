//go:build minirehs_regions

package secvec_tests

import (
	"testing"

	sv "github.com/yaklang/secvec"
)

func BenchmarkResultCandidates(b *testing.B) {
	m, err := sv.DefaultPayloadModel()
	if err != nil {
		b.Fatal(err)
	}
	d, err := sv.DefaultHTTPDetector()
	if err != nil {
		b.Fatal(err)
	}
	cfg, err := sv.DefaultHTTPScreenConfig()
	if err != nil {
		b.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		wire bool
		data string
	}{
		{"PayloadPass", false, "quarterly/2026/image_001.png"},
		{"PayloadLocal", false, "JyBCRSA0Mj00Mi0t"},
		{"PayloadModel", false, "42' OR 6+5=11--"},
		{"HTTPPass", true, "GET /records?view=recent&page=2 HTTP/1.1\r\nHost: example.test\r\n\r\n"},
		{"HTTPMixed", true, "GET /records?a=JyBCRSA0Mj00Mi0t&b=cmd%20%2Fc%20hostname HTTP/1.1\r\nHost: example.test\r\n\r\n"},
	} {
		raw := []byte(tc.data)
		for _, mode := range []string{"Off", "On"} {
			b.Run(mode+"/"+tc.name, func(b *testing.B) {
				var w sv.HTTPRegionWorkspace
				w.SetFramingOptions(sv.HTTPFramingOptions{WireMessage: true})
				defer w.Close()
				b.ReportAllocs()
				b.SetBytes(int64(len(raw)))
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					var err error
					if mode == "On" {
						if tc.wire {
							_, _, _, err = d.ShadowResultWithCandidatesInto(raw, cfg, nil, &w, sv.HTTPInputComplete)
						} else {
							_, err = m.DetectPayloadResultWithCandidates(raw, sv.PayloadResultOptions{})
						}
					} else {
						if tc.wire {
							_, _, _, err = d.ShadowResultInto(raw, cfg, nil, &w, sv.HTTPInputComplete)
						} else {
							_, err = m.DetectPayloadResult(raw, sv.PayloadResultOptions{})
						}
					}
					if err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
