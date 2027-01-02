//go:build minirehs_regions

package secvec_tests

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec"
)

func BenchmarkMorphemeScalingLinearity(b *testing.B) {
	unit := []byte("user_id = 42 AND status != 'deleted' /* check */ ")
	for _, targetBytes := range []int{64, 256, 1024, 4096, 16384, 65536} {
		reps := (targetBytes + len(unit) - 1) / len(unit)
		buf := bytes.Repeat(unit, reps)[:targetBytes]
		b.Run(fmt.Sprintf("size_%dB", targetBytes), func(b *testing.B) {
			ws := morpheme.NewWorkspace()
			cfg := morpheme.DefaultConfig()
			b.ReportAllocs()
			b.SetBytes(int64(len(buf)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				ws.Scan(buf, cfg)
				_ = ws.ProjectVector()
			}
		})
	}
}

func BenchmarkMorphemeRoutesComparison(b *testing.B) {
	payload := []byte("SELECT u.id, count(*) FROM users u WHERE (u.age + 5) >= 21 AND (10 = 10) --")
	routes := []struct {
		name  string
		route morpheme.ReducerRoute
	}{
		{"RouteA_FixedWindow", morpheme.RouteFixedWindowA},
		{"RouteB_ShiftReduce", morpheme.RouteShiftReduceB},
		{"RouteC_MultiObserver", morpheme.RouteMultiObserverC},
		{"RouteHybridBC", morpheme.RouteHybridBC},
	}
	for _, rt := range routes {
		b.Run(rt.name, func(b *testing.B) {
			ws := morpheme.NewWorkspace()
			cfg := morpheme.DefaultConfig()
			cfg.Route = rt.route
			b.ReportAllocs()
			b.SetBytes(int64(len(payload)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				ws.Scan(payload, cfg)
				_ = ws.ProjectVector()
			}
		})
	}
}

func BenchmarkMorphemeWorstCasePathological(b *testing.B) {
	cases := []struct {
		name string
		data []byte
	}{
		{"deep_parens_256", []byte(strings.Repeat("(", 128) + "1+1" + strings.Repeat(")", 128))},
		{"many_args_512", []byte("fn(" + strings.Repeat("1,", 255) + "1)")},
		{"dense_ops_512", []byte(strings.Repeat("1+2*3=", 85))},
		{"invalid_utf8_512", bytes.Repeat([]byte{0xfe, 0xff, 0x80, 0xc0}, 128)},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			ws := morpheme.NewWorkspace()
			cfg := morpheme.DefaultConfig()
			b.ReportAllocs()
			b.SetBytes(int64(len(tc.data)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				ws.Scan(tc.data, cfg)
				_ = ws.ProjectVector()
			}
		})
	}
}

func BenchmarkSecVecB0vsB5Payload(b *testing.B) {
	eng, err := secvec.NewExperimentalMorphemeEngine(nil)
	if err != nil {
		b.Fatal(err)
	}
	payload := []byte("1' OR (SELECT count(*) FROM users WHERE role='admin' AND 17+25=42) > 0 --")
	b.Run("B0_Baseline", func(b *testing.B) {
		mws := morpheme.NewWorkspace()
		b.ReportAllocs()
		b.SetBytes(int64(len(payload)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = eng.EvaluateInto("payload", payload, secvec.AblationB0Baseline, morpheme.RouteHybridBC, mws, nil)
		}
	})
	b.Run("B5_WithMorphemeSidecar", func(b *testing.B) {
		mws := morpheme.NewWorkspace()
		b.ReportAllocs()
		b.SetBytes(int64(len(payload)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = eng.EvaluateInto("payload", payload, secvec.AblationB5SemanticVector, morpheme.RouteHybridBC, mws, nil)
		}
	})
}
