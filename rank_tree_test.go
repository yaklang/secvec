package secvec

import (
	"math"
	"math/rand"
	"testing"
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
		f := httpSplitFloor(cut)
		for _, x := range []float32{
			0, math.Float32frombits(1 << 31), f, math.Nextafter32(f, float32(math.Inf(1))), math.Nextafter32(f, float32(math.Inf(-1))),
			float32(math.Inf(1)), float32(math.Inf(-1)), math.Float32frombits(0xff800001), math.Float32frombits(0x7fc00001), math.Float32frombits(rng.Uint32()),
		} {
			if (rankKey(x) <= rankKey(f)) != (float64(x) <= cut) {
				t.Fatalf("float32 %08x, cut %.17g", math.Float32bits(x), cut)
			}
		}
	}
}

func TestRankExpressionBlocks(t *testing.T) {
	m := &httpForest{width: len(rankKeys{})}
	for i := 0; i < 8; i++ {
		tree := make([]httpParamNode, 13)
		for k := range tree {
			tree[k] = httpParamNode{feature: httpParamLeaf, value: float64(k + i)}
			if k < 6 {
				tree[k] = httpParamNode{feature: 1023, left: uint8(2*k + 1), right: uint8(2*k + 2)}
			}
		}
		m.trees = append(m.trees, tree)
	}
	f := compileRankForest(m)
	if len(f.blocks) != 1 {
		t.Fatal("expected a compiled block for shallow trees")
	}
	v := make([]float32, m.width)
	var keys rankKeys
	for _, x := range []float32{-1, math.Float32frombits(1 << 31), 0, 1, math.Float32frombits(0xff800001)} {
		v[1023] = x
		keys.encode(v)
		if f.score(v, &keys) != m.margin(v) {
			t.Fatalf("changed high-column split at %08x", math.Float32bits(x))
		}
	}
}

func TestRankTreeBlocks(t *testing.T) {
	r := rand.New(rand.NewSource(401))
	m := &httpForest{bias: 1.0 / 3, width: viewRankWidth}
	for i := 0; i < 24; i++ {
		splits := []int{0, 1, 10, 12, 16, 22, 30, 31}[i%8]
		tree := make([]httpParamNode, 2*splits+1)
		for j := range tree {
			tree[j] = httpParamNode{value: r.NormFloat64(), feature: httpParamLeaf}
			if j < splits {
				tree[j].feature = uint16(r.Intn(m.width))
				tree[j].left, tree[j].right = uint8(j*2+1), uint8(j*2+2)
			}
		}
		m.trees = append(m.trees, tree)
	}
	f := compileRankForest(m)
	if len(f.blocks) != 3 || f.fallback != nil {
		t.Fatal("expected compiled blocks")
	}
	var k rankKeys
	v := make([]float32, m.width)
	for i := 0; i < 1024; i++ {
		for j := range v {
			v[j] = math.Float32frombits(r.Uint32())
		}
		k.encode(v)
		for j, tree := range m.trees {
			b := &f.blocks[j/8]
			a := &b.tree[j%8]
			var p uint8
			for step := 0; step < b.depth; step++ {
				p = a.next(&k, p)
			}
			if math.Float64bits(a.values[p&31]) != math.Float64bits(httpLeaf(tree, v)) {
				t.Fatal("changed leaf", i, j)
			}
		}
		if math.Float64bits(f.score(v, &k)) != math.Float64bits(m.margin(v)) {
			t.Fatal("changed sum", i)
		}
	}
	testFallback := func() {
		t.Helper()
		q := compileRankForest(m)
		if len(q.blocks) != 0 || q.fallback != m || q.score(v, &k) != m.margin(v) {
			t.Fatal("lost scalar fallback")
		}
	}
	m.trees = m.trees[:23]
	testFallback()
	leaf := httpParamNode{feature: httpParamLeaf, value: -2}
	deep := []httpParamNode{leaf}
	for i := 0; i < 9; i++ {
		n := uint8(len(deep))
		deep[n-1] = httpParamNode{left: n, right: n + 1}
		deep = append(deep, leaf, leaf)
	}
	m.trees = append(m.trees, deep)
	testFallback()
}
