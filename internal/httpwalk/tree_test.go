package httpwalk

import (
	"math"
	"testing"
)

// Use the inclusive reference comparison, independently of the compiled
// split representation. Exercise the last coordinate of a 256-wide vector.
func TestCutNeighbors(t *testing.T) {
	negative, positive := float32(math.Inf(-1)), float32(math.Inf(1))
	var x [256]float32
	edges := []float32{negative, -math.MaxFloat32, -1, -math.SmallestNonzeroFloat32, math.Float32frombits(1 << 31),
		0, math.SmallestNonzeroFloat32, 1, math.MaxFloat32, positive, math.Float32frombits(0x7fa12345), float32(math.NaN())}
	for _, cut := range edges {
		var b [1]Block
		if ok := b[0].SetSplit(0, 1, 255, cut); !ok {
			if cut != positive {
				t.Errorf("unexpected fallback at %v", cut)
			}
			continue
		} else if cut == positive {
			t.Fatal("positive infinity requires an inclusive comparison")
		}
		neighbors := []float32{math.Nextafter32(cut, negative), cut, math.Nextafter32(cut, positive)}
		for _, depth := range []int{3, 5} {
			for j := 0; j < 1<<depth; j++ {
				b[0].SetLeaf(0, j, float64(1+(j>>(depth-1))))
			}
			for _, value := range append(neighbors, edges...) {
				x[255] = value
				want := 2.0
				if value <= cut {
					want = 1
				}
				got := Sum3(b[:], 0, x[:])
				if depth == 5 {
					got = Sum5(b[:], 0, x[:])
				}
				if got != want {
					t.Fatalf("depth %d, %08x <= %08x: got %g, want %g", depth, math.Float32bits(value), math.Float32bits(cut), got, want)
				}
			}
		}
	}
}

func TestBlockOrderAndBounds(t *testing.T) {
	var blocks [3]Block
	for i := range blocks {
		b := &blocks[i]
		// The right subtree needs a coordinate outside the supplied
		// slice. The checked traversal visits only the left branch.
		b.SetSplit(0, 1, 0, 0)
		b.SetSplit(0, 3, 255, 0)
		for j := 0; j < 32; j++ {
			b.SetLeaf(0, j, -1<<54)
			b.SetLeaf(1, j, float64(i+1))
			if i != len(blocks)-1 {
				b.SetLeaf(7, j, 1<<54)
			}
		}
	}
	var x [256]float32
	for _, n := range []int{1, 255, 256} {
		for _, sum := range []func([]Block, float64, []float32) float64{Sum3, Sum5} {
			for prefix := 0; prefix <= len(blocks); prefix++ {
				s := sum(blocks[:prefix], 1<<54, x[:n])
				if got := sum(blocks[prefix:], s, x[:n]); got != 3 {
					t.Fatalf("width %d, prefix %d: got %g", n, prefix, got)
				}
			}
		}
		if got := blocks[2].Add5(1<<54, x[:n]); got != 3 {
			t.Fatalf("single block, width %d: got %g", n, got)
		}
	}
}
