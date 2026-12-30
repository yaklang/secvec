package secvec_tests

import (
	"math"
	"math/rand"
	"testing"

	"github.com/yaklang/secvec"
)

func TestRankOrderedKeys(t *testing.T) {
	rng := rand.New(rand.NewSource(352))
	for i := 0; i < 10000; i++ {
		cut := rng.NormFloat64()
		switch i {
		case 0:
			cut = math.SmallestNonzeroFloat64
		case 1:
			cut = -math.SmallestNonzeroFloat64
		case 2:
			cut = math.Copysign(0, -1)
		case 3:
			cut = 0
		case 4:
			cut = -1e6
		case 5:
			cut = 1e6
		case 6:
			cut = -math.SmallestNonzeroFloat32
		}
		f := secvec.RankSplit(cut)
		for _, x := range []float32{
			0, math.Float32frombits(1 << 31), f, math.Nextafter32(f, float32(math.Inf(1))), math.Nextafter32(f, float32(math.Inf(-1))),
			float32(math.Inf(1)), float32(math.Inf(-1)), math.Float32frombits(0xff800001), math.Float32frombits(0x7fc00001), math.Float32frombits(rng.Uint32()),
		} {
			if (secvec.RankOrder(x) <= secvec.RankOrder(f)) != (float64(x) <= cut) {
				t.Fatalf("float32 %08x, cut %.17g", math.Float32bits(x), cut)
			}
		}
	}
}

func TestRankExpressionBlocks(t *testing.T) {
	m := secvec.RankForestSpec{Width: secvec.RankKeyWidth}
	for i := 0; i < 8; i++ {
		tree := make([]secvec.RankNode, 13)
		for k := range tree {
			tree[k] = secvec.RankNode{Feature: secvec.RankLeaf, Value: float64(k + i)}
			if k < 6 {
				tree[k] = secvec.RankNode{Feature: 1023, Left: uint8(2*k + 1), Right: uint8(2*k + 2)}
			}
		}
		m.Trees = append(m.Trees, tree)
	}
	f := compileForest(t, m)
	layout := readRankTrace(t, f, make([]float32, m.Width))
	if layout.Blocks != 1 {
		t.Fatal("expected a compiled block for shallow trees")
	}
	v := make([]float32, m.Width)

	for _, x := range []float32{-1, math.Float32frombits(1 << 31), 0, 1, math.Float32frombits(0xff800001)} {
		v[1023] = x
		result := readRankTrace(t, f, v)
		if result.Score != result.Margin {
			t.Fatalf("changed high-column split at %08x", math.Float32bits(x))
		}
	}
}

func TestRankTreeBlocks(t *testing.T) {
	r := rand.New(rand.NewSource(401))
	m := secvec.RankForestSpec{Bias: 1.0 / 3, Width: len(secvec.PayloadViewVector{})}
	for i := 0; i < 24; i++ {
		splits := []int{0, 1, 10, 12, 16, 22, 30, 31}[i%8]
		tree := make([]secvec.RankNode, 2*splits+1)
		for j := range tree {
			tree[j] = secvec.RankNode{Value: r.NormFloat64(), Feature: secvec.RankLeaf}
			if j < splits {
				tree[j].Feature = uint16(r.Intn(m.Width))
				tree[j].Left, tree[j].Right = uint8(j*2+1), uint8(j*2+2)
			}
		}
		m.Trees = append(m.Trees, tree)
	}
	f := compileForest(t, m)
	layout := readRankTrace(t, f, make([]float32, m.Width))
	if layout.Blocks != 3 || layout.Scalar {
		t.Fatal("expected compiled blocks")
	}

	v := make([]float32, m.Width)
	for i := 0; i < 1024; i++ {
		for j := range v {
			v[j] = math.Float32frombits(r.Uint32())
		}
		result := readRankTrace(t, f, v)
		if len(result.Leaves) != len(m.Trees) {
			t.Fatal("incomplete leaf trace")
		}
		for j, tree := range m.Trees {
			if math.Float64bits(result.Leaves[j]) != math.Float64bits(referenceRankLeaf(tree, v)) {
				t.Fatal("changed leaf", i, j)
			}
		}
		if math.Float64bits(result.Score) != math.Float64bits(result.Margin) {
			t.Fatal("changed sum", i)
		}
	}
	testFallback := func() {
		t.Helper()
		q := readRankTrace(t, compileForest(t, m), v)
		if q.Blocks != 0 || !q.Scalar || !q.UsesSource || q.Score != q.Margin || q.Margin != referenceRankMargin(m, v) {
			t.Fatal("lost scalar fallback")
		}
	}
	m.Trees = m.Trees[:23]
	testFallback()
	leaf := secvec.RankNode{Feature: secvec.RankLeaf, Value: -2}
	deep := []secvec.RankNode{leaf}
	for i := 0; i < 9; i++ {
		n := uint8(len(deep))
		deep[n-1] = secvec.RankNode{Left: n, Right: n + 1}
		deep = append(deep, leaf, leaf)
	}
	m.Trees = append(m.Trees, deep)
	testFallback()
}
