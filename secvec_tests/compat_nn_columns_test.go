//go:build cgo

package secvec_tests

import (
	"math"
	"testing"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/vecplan"
)

// Padding a four-tree ensemble with a zero tree forces the general native
// kernel. The tree may cover fewer classes than the neural head. In that
// case every extra logit must keep its bias and neural contribution.
func TestNativeTreeColumnBounds(t *testing.T) {
	m, v, _ := headTieFixture(t, 128)
	n := len(m.Classes)
	tr := m.TreeV3
	q, ok := m.LexicalHead()
	if !ok {
		t.Fatal("missing lexical head")
	}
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
		build := func(count int) *secvec.LexicalKernel {
			tr.NumTrees = count
			cm, _ := q.CompileKernel(m, false)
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
			run := func(cm *secvec.LexicalKernel) []float64 {
				out, ok := cm.ClassOutput(v[:])
				if !ok || len(out) != n {
					t.Fatal("missing class outputs")
				}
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
	weights := make([]int8, vecplan.LexicalBuckets*width)
	for k := 0; k < vecplan.LexicalBuckets; k += 2 {
		weights[k*width+2+(k/2)%(width-2)] = int8(k / 2)
	}
	q := residualTable(t, width, .00137, weights)
	dense, _ := q.CompileKernel(m, true)
	indexed, _ := q.CompileKernel(m, false)
	if indexed == nil || dense == nil || !q.Layout().Sparse || !q.Layout().SkipsEmpty {
		t.Fatal("missing native lexical projection")
	}
	tables := indexed.Tables()
	if tables.VectorWeights || tables.VectorIndex || tables.VectorPacked {
		t.Fatal("vector calibration retained lexical head")
	}
	if tables.Index && (tables.Weights || !tables.Packed) {
		t.Fatal("inconsistent packed table")
	}
	var buf [4096]byte
	for i := range buf {
		buf[i] = byte(i*37 + i/13)
	}
	for _, n := range []int{1, 2, 3, 4, 5, 63, 95, 96, 97, 98, 99, 100, 129, 191, 192, 193, 513, 2048, 4096} {
		var got, want [64]float32
		raw := buf[:n:n]
		denseResult := dense.Inspect(v[:], raw)
		want = denseResult.Saved
		if !denseResult.Available || !denseResult.Tie {
			t.Fatalf("length %d: missing reference tie", n)
		}
		indexedResult := indexed.Inspect(v[:], raw)
		got = indexedResult.Saved
		if !indexedResult.Available || !indexedResult.Tie {
			t.Fatalf("length %d: missing tie", n)
		}
		for i, x := range got {
			if math.Float32bits(x) != math.Float32bits(want[i]) {
				t.Fatalf("length %d class %d: got %08x want %08x", n, i, math.Float32bits(x), math.Float32bits(want[i]))
			}
		}
	}
}
