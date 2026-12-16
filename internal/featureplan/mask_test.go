package featureplan

import (
	"slices"
	"testing"
)

func TestFirstUse(t *testing.T) {
	trees := make([][]uint16, 17)
	trees[0] = []uint16{0, 63, 64, Leaf, 255}
	trees[7] = []uint16{63, 63, 128, 129}
	trees[8] = []uint16{0, 64, 383, 384, Leaf, 255}
	trees[16] = []uint16{384, 575, 1, 1}
	p := Compile(576, trees, func(j uint16) uint16 { return j })
	want := [][]uint16{{0, 63, 64, 255, 128, 129}, {383, 384}, {575, 1}}
	if len(p.First) != len(want) {
		t.Fatal(p.First)
	}
	for i, b := range want {
		if !slices.Equal(b, p.First[i]) {
			t.Fatalf("block %d: %v", i, p.First[i])
		}
	}
	for i := range p.Width {
		want := false
		for _, tree := range trees {
			want = want || slices.Contains(tree, uint16(i))
		}
		if p.Mask.Has(i) != want {
			t.Fatalf("coordinate %d: want %v", i, want)
		}
	}
}
