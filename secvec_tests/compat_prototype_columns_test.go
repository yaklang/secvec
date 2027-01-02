package secvec_tests

import (
	"math"
	"testing"

	"github.com/yaklang/secvec/internal/ordered"
)

func TestPrototypeColumnOrder(t *testing.T) {
	// Exercise a partial block, gaps between active columns, an unaligned
	// start, and a final block that ends at the last element of the table.
	const stride = 1031
	var table [stride * 256]float32
	for i := range table {
		table[i] = float32((i*43)%173-88) / 127
	}
	for _, width := range []int{1, 3, 4, 7, 64, 237, 1024} {
		for _, start := range []int{0, 3, stride - width} {
			for nz := 0; nz <= 16; nz++ {
				q := [256]float32{}
				for j := 0; j < nz; j++ {
					q[255-j*13] = float32(j-7)/11 + .03125
				}
				ref := make([]float32, width)
				got := make([]float32, width)
				for i := range ref {
					ref[i] = float32(i) / 17
					got[i] = ref[i]
				}
				for d, w := range q {
					if w != 0 {
						for i, v := range table[d*stride+start : d*stride+start+width] {
							ref[i] += w * v
						}
					}
				}
				ordered.AddPrototypeColumns(got, q[:], table[:], stride, start)
				for i, v := range got {
					if math.Float32bits(v) != math.Float32bits(ref[i]) {
						t.Fatalf("width=%d start=%d active=%d column=%d got %g want %g", width, start, nz, i, v, ref[i])
					}
				}
			}
		}
	}
}
