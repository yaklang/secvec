//go:build !purego && !race

package ordered

import (
	"math"
	"math/rand"
	"testing"
)

func TestVerifiedRows(t *testing.T) {
	r := rand.New(rand.NewSource(1748))
	for _, n := range []int{1, 3, 7, 16, 64, 96, 128, 193, 256} {
		var input [256]float64
		x := input[:n]
		w := make([]float32, 81*n)
		for i := range w {
			w[i] = r.Float32()*2 - 1
		}
		for i := range x {
			x[i] = r.NormFloat64()
		}
		w[0] = 0
		p := Pack(w, 81, n)
		if p == nil {
			t.Fatal("no full block")
		}
		for _, base := range []int{0, 16, 48} {
			dst := make([]float64, 81-base)
			for i := range dst {
				dst[i] = r.NormFloat64()
			}
			ref := append([]float64(nil), dst...)
			rows := p.Verify(w).Dense(dst, base, x)
			if rows != len(dst)&^15 {
				t.Fatalf("base %d rows %d", base, rows)
			}
			for i, a := range ref {
				if i < rows {
					for j, v := range x {
						a += float64(w[(base+i)*n+j]) * v
					}
				}
				if math.Float64bits(a) != math.Float64bits(dst[i]) {
					t.Fatalf("width %d base %d row %d", n, base, i)
				}
			}
		}
		w[0] = math.Float32frombits(1 << 31)
		var dst [16]float64
		if p.Verify(w).Dense(dst[:], 0, x) != 0 || p.Verify(w[:n]).Dense(dst[:], 0, x) != 0 {
			t.Fatal("changed matrix was used")
		}
	}
}
