//go:build cgo && secvec_avx2_tiles && !amd64.v3

package secvec_tests

import (
	"math"
	"testing"

	"github.com/yaklang/secvec/vecplan"
)

// The lexical multiply and add have separate rounding points on baseline
// amd64. Force a tie so the real native residual is exposed for comparison.
func TestTiledLexicalResidualBits(t *testing.T) {
	m, v, _ := headTieFixture(t, 128)
	m.TreeV3.ClassBias[0] = 1e-6
	var raw [2051]byte
	for i := range raw {
		raw[i] = byte(29*i + i/31)
	}
	for width := 16; width <= 33; width++ {
		weights := make([]int8, vecplan.LexicalBuckets*width)
		for i := range weights {
			if i%width >= 2 && i/width%7 != 0 {
				weights[i] = int8((i*41+i/23)%255 - 127)
			}
		}
		q := residualTable(t, width, .0013, weights)
		kernel, ok := q.CompileKernel(m, true)
		if !ok {
			t.Fatal("native model unavailable")
		}
		for _, n := range []int{3, 4, 5, 66, 67, 95, 96, 97, 98, 99, 100, 130, 131, 132, 193, 194, 195, 511, len(raw)} {
			var got, want [64]float32
			obs := kernel.Inspect(v[:], raw[:n])
			got = obs.Saved
			if !obs.Available || !obs.Tie {
				t.Fatalf("width %d len %d expected tie", width, n)
			}
			q.ProjectResidualLogits(raw[:n], want[:m.DeepV3.OutClasses])
			for j, x := range got {
				if math.Float32bits(x) != math.Float32bits(want[j]) {
					t.Fatalf("width %d len %d class %d got %08x want %08x", width, n, j, math.Float32bits(x), math.Float32bits(want[j]))
				}
			}
		}
	}
}
