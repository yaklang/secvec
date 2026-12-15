//go:build cgo

package secvec

import (
	"math"
	"testing"
)

// Padding a four-tree ensemble with a zero tree forces the general native
// kernel. The tree may cover fewer classes than the neural head. In that
// case every extra logit must keep its bias and neural contribution.
func TestNativeTreeColumnBounds(t *testing.T) {
	m, v, _ := headTieFixture(t, 128)
	n := len(m.Classes)
	tr := m.TreeV3
	tr.Depth = 5
	tr.FeatIdx = make([]uint16, 5*tr.Depth)
	tr.Thresholds = make([]float32, len(tr.FeatIdx))
	for i := range tr.FeatIdx {
		tr.FeatIdx[i] = []uint16{0, 1, 127, 128, 65535}[i%5]
		tr.Thresholds[i] = []float32{1, -1, 0, -1, float32(math.NaN())}[i%5]
	}
	for i := range tr.ClassBias {
		tr.ClassBias[i] = float32(i+1) / 32
	}
	for width := 24; width <= 33; width++ {
		tr.OutClasses = width
		tr.LeafValues = make([]float32, 5*32*width)
		for i := 0; i < 4*32*width; i++ {
			tr.LeafValues[i] = float32((i*31+i/7)%211-100) / 317
		}
		build := func(count int) *cFastModel {
			tr.NumTrees = count
			cm := buildCFastModel(m)
			if cm == nil {
				t.Fatal("missing native model")
			}
			return cm
		}
		grouped, general := build(4), build(5)
		for mask := 0; mask < 8; mask++ {
			v[0] = float32(1 + mask&1)
			v[1] = -float32(mask >> 1 & 1)
			v[127] = float32(mask >> 2 & 1)
			run := func(cm *cFastModel) []float64 {
				out := make([]float64, n)
				cm.runCFusedInfer(v[:], make([]float32, n), make([]int32, n), make([]float64, n), out, false, false)
				return out
			}
			got, want := run(grouped), run(general)
			for i := range got {
				if math.Float64bits(got[i]) != math.Float64bits(want[i]) {
					t.Fatalf("width=%d mask=%d class=%d got=%g want=%g", width, mask, i, got[i], want[i])
				}
			}
		}
	}
}

// A native tie exposes the pre-calibration residual. Compare the actual
// projections against an unindexed slab, including all signed int8 values
// and lengths on both sides of the sampling boundary.
func TestNativePackedLexicalBits(t *testing.T) {
	m, v, _ := headTieFixture(t, 128)
	m.TreeV3.ClassBias[0] = 1e-6
	width := len(m.Classes)
	q := &quantizedLexical{classes: width, scale: .00137, weights: make([]int8, lexicalBuckets*width)}
	for k := 0; k < lexicalBuckets; k += 2 {
		q.weights[k*width+2+(k/2)%(width-2)] = int8(k / 2)
	}
	m.lexical = q
	dense := buildCFastModel(m)
	q.indexRows()
	indexed := buildCFastModel(m)
	if indexed == nil || dense == nil || q.sparse == nil || q.sparse.used == nil {
		t.Fatal("missing native lexical projection")
	}
	if indexed.vectorCtx.lexicalWeights != nil || indexed.vectorCtx.lexicalIndex != nil || indexed.vectorCtx.lexicalPacked != nil {
		t.Fatal("vector calibration retained lexical head")
	}
	if indexed.ctx.lexicalIndex != nil && (indexed.ctx.lexicalWeights != nil || indexed.ctx.lexicalPacked == nil) {
		t.Fatal("inconsistent packed table")
	}
	var buf [4096]byte
	for i := range buf {
		buf[i] = byte(i*37 + i/13)
	}
	for _, n := range []int{1, 2, 3, 4, 5, 63, 95, 96, 97, 98, 99, 100, 129, 191, 192, 193, 513, 2048, 4096} {
		var got, want [64]float32
		raw := buf[:n:n]
		if _, tie := dense.runCFusedFastVerdict(v[:], 128, raw, &want); !tie {
			t.Fatalf("length %d: missing reference tie", n)
		}
		if _, tie := indexed.runCFusedFastVerdict(v[:], 128, raw, &got); !tie {
			t.Fatalf("length %d: missing tie", n)
		}
		for i, x := range got {
			if math.Float32bits(x) != math.Float32bits(want[i]) {
				t.Fatalf("length %d class %d: got %08x want %08x", n, i, math.Float32bits(x), math.Float32bits(want[i]))
			}
		}
	}
}
