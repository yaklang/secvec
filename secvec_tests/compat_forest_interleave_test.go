package secvec_tests

import (
	"math"
	"math/rand"
	"testing"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/ordered"
)

func TestForestInterleave(t *testing.T) {
	rng := rand.New(rand.NewSource(728))
	x := []float32{0, float32(math.NaN()), float32(math.Inf(1)), float32(math.Inf(-1)), .5, -1}
	for depth := 1; depth <= 10; depth++ {
		for trees := 1; trees <= 12; trees++ {
			f := ordered.Forest{NumTrees: trees, Depth: depth, OutClasses: 4, ClassBias: []float32{.1, .3, -.4, .5}}
			stride := f.OutClasses << depth
			for i := 0; i < trees*depth; i++ {
				f.FeatIdx = append(f.FeatIdx, uint16(rng.Intn(len(x)+1)))
				f.Thresholds = append(f.Thresholds, x[rng.Intn(len(x))])
			}
			for i := 0; i < stride*trees; i++ {
				f.LeafValues = append(f.LeafValues, float32(math.Ldexp(rng.NormFloat64(), rng.Intn(110)-55)))
			}
			for d := 0; d <= len(x)+1; d++ {
				got := [3]float64{1, 2, 3}
				want := got
				f.AddLogits(x, d, got[:])
				single := f
				single.NumTrees = 1
				for i := 0; i < trees; i++ {
					single.AddLogits(x, d, want[:])
					single.ClassBias = nil
					single.LeafValues = single.LeafValues[stride:]
					single.FeatIdx = single.FeatIdx[depth:]
					single.Thresholds = single.Thresholds[depth:]
				}
				if want != got {
					t.Fatalf("trees=%d depth=%d usable=%d: %v vs %v", trees, depth, d, got, want)
				}
			}
		}
	}
}

func BenchmarkPayloadForestGo(b *testing.B) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		b.Fatal(err)
	}
	if m.TreeV3 == nil {
		b.Skip("no forest")
	}
	x := make([]float32, m.InputDim)
	out := make([]float64, m.TreeV3.OutClasses)
	for i := range x {
		x[i] = float32(i%10) / 10
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		(*ordered.Forest)(m.TreeV3).AddLogits(x, len(x), out)
	}
}
