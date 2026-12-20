//go:build minirehs_regions

package secvec

import (
	"math"
	"math/rand"
	"testing"
)

func TestRankBandsExact(t *testing.T) {
	m, err := DefaultHTTPRegionRanker()
	if err != nil {
		t.Fatal(err)
	}
	if len(m.bands) < 2 {
		t.Fatal("density partition not exercised")
	}
	var v [88]float32
	check := func() {
		t.Helper()
		if m.canDeferSpectrum(v[:]) {
			for _, tree := range m.trees {
				n := tree[0]
				for n.feature != httpParamLeaf {
					if n.feature >= TransitionDimStart && n.feature < SketchDimStart+SketchDimCount {
						t.Fatalf("visited deferred feature %d", n.feature)
					}
					if float64(v[n.feature]) <= n.value {
						n = tree[n.left]
					} else {
						n = tree[n.right]
					}
				}
			}
		}
		want := float32(sigmoid64(m.margin(v[:])))
		if got := m.probability(v[:]); math.Float32bits(got) != math.Float32bits(want) {
			t.Fatalf("rank changed: %g want %g", got, want)
		}
	}
	for _, b := range m.bands {
		clear(v[:])
		v[DimSymbolDensity] = b.through
		check()
		if b.probability != m.probability(v[:]) {
			t.Fatal("band edge")
		}
		for _, g := range b.guards {
			for _, x := range []float32{g.upper, math.Nextafter32(g.upper, float32(math.Inf(-1))), math.Nextafter32(g.upper, float32(math.Inf(1))), float32(math.NaN())} {
				v[g.feature] = x
				check()
			}
			v[g.feature] = 0
		}
	}
	for _, tree := range m.trees {
		for _, n := range tree {
			if n.feature == httpParamLeaf {
				continue
			}
			clear(v[:])
			x := httpSplitFloor(n.value)
			for _, a := range []float32{x, math.Nextafter32(x, float32(math.Inf(1))), float32(math.Inf(-1)), float32(math.NaN())} {
				v[n.feature] = a
				check()
			}
		}
	}
	rng := rand.New(rand.NewSource(73))
	for i := 0; i < 10000; i++ {
		clear(v[:])
		v[DimSymbolDensity] = rng.Float32()
		for j := 0; j < i%33; j++ {
			v[rng.Intn(len(v))] = rng.Float32()*2 - 1
		}
		check()
	}
}

func TestRankDeferralBoundaries(t *testing.T) {
	leaf := httpParamNode{feature: httpParamLeaf}
	branch := func(feature uint16, cut float64) []httpParamNode {
		return []httpParamNode{
			{feature: DimBracketNesting, left: 1, right: 2, value: cut}, leaf,
			{feature: feature, left: 3, right: 4}, leaf, leaf,
		}
	}
	below := math.Nextafter(.5, 0)
	m := &HTTPRegionRanker{httpForest: httpForest{width: 88, trees: [][]httpParamNode{
		branch(TransitionDimStart, .5), branch(SketchDimStart, below),
	}}}
	m.deferred = compileRankDeferral(&m.httpForest)
	var v [88]float32
	v[DimBracketNesting] = httpSplitFloor(below)
	if len(m.deferred) != 1 || !m.canDeferSpectrum(v[:]) {
		t.Fatal("lost inclusive floor or repeated guard")
	}
	for _, x := range []float32{.5, float32(math.Inf(1)), float32(math.NaN())} {
		v[DimBracketNesting] = x
		if m.canDeferSpectrum(v[:]) {
			t.Fatal("unproven right branch", x)
		}
	}
	// Put the dependent split on a left branch in just one tree.
	clear(v[:])
	root := &m.trees[1][0]
	root.left, root.right = root.right, root.left
	m.deferred = compileRankDeferral(&m.httpForest)
	if m.canDeferSpectrum(v[:]) {
		t.Fatal("dependency on left path was ignored")
	}
	m.trees = [][]httpParamNode{branch(DimBracketNesting, .5)}
	m.deferred = compileRankDeferral(&m.httpForest)
	if !m.canDeferSpectrum(v[:]) {
		t.Fatal("independent forest still required the spectrum")
	}
}

func TestRankBandCustomModels(t *testing.T) {
	leaf := func(x float64) httpParamNode { return httpParamNode{feature: httpParamLeaf, value: x} }
	for _, threshold := range []float64{math.Nextafter(.5, 0), math.Nextafter(.5, 1), math.SmallestNonzeroFloat64, -.25} {
		x := httpSplitFloor(threshold)
		if float64(x) > threshold || float64(math.Nextafter32(x, float32(math.Inf(1)))) <= threshold {
			t.Fatal("non-representable split", threshold)
		}
		m := &HTTPRegionRanker{httpForest: httpForest{width: 88, trees: [][]httpParamNode{
			{{feature: DimSymbolDensity, left: 1, right: 2, value: threshold}, leaf(-1), leaf(1)},
			{{feature: 2, left: 1, right: 2, value: threshold}, leaf(0), leaf(2)},
		}}}
		m.bands = compileRankBands(&m.httpForest)
		if (m.bands == nil) != (threshold < 0) {
			t.Fatal("fallback")
		}
		for _, a := range []float32{x, .5, math.Nextafter32(x, 1)} {
			for _, b := range []float32{x, .5, math.Nextafter32(x, 1)} {
				var v [88]float32
				v[DimSymbolDensity], v[2] = a, b
				want := float32(sigmoid64(m.margin(v[:])))
				if m.rank(v[:], 0) != want*want {
					t.Fatal("custom rank")
				}
			}
		}
	}
	var empty HTTPRegionRanker
	if empty.rank(nil, .5) != .5 {
		t.Fatal("zero ranker")
	}
}

func BenchmarkHTTPRank(b *testing.B) {
	m, err := DefaultHTTPRegionRanker()
	if err != nil {
		b.Fatal(err)
	}
	plain := *m
	plain.bands = nil
	var prefixes [256][88]float32
	for i := range prefixes {
		prefixes[i][DimSymbolDensity] = float32(i%32) / 64
		if i%9 == 0 {
			prefixes[i][DimPrimSQLDML] = 1
		}
	}
	for _, r := range []struct {
		name string
		m    *HTTPRegionRanker
	}{{"full", &plain}, {"bands", m}} {
		b.Run(r.name, func(b *testing.B) {
			var acc float32
			for i := 0; i < b.N; i++ {
				acc += r.m.rank(prefixes[i&255][:], .1)
			}
			if acc <= 0 {
				b.Fatal(acc)
			}
		})
	}
}

func TestShallowRankMiddleFeatures(t *testing.T) {
	m := &HTTPRegionRanker{httpForest: httpForest{width: 88, bias: 1.0 / 7}}
	leaf := func(v float64) httpParamNode { return httpParamNode{feature: httpParamLeaf, value: v} }
	for i := 0; i < 8; i++ {
		m.trees = append(m.trees, []httpParamNode{
			{feature: uint16(TransitionDimStart + i), left: 1, right: 2, value: math.Nextafter(.25, 0)},
			leaf(float64(i) / 31),
			{feature: uint16(SketchDimStart + i), left: 3, right: 4, value: -.5},
			leaf(-.31), leaf(.49),
		})
	}
	m.shallow = compileHTTPBlocks(m.trees, 3)
	if len(m.shallow) != 1 {
		t.Fatal("shallow ranker not compiled")
	}
	var v [88]float32
	for i := range m.trees {
		for _, x := range []float32{.25, math.Nextafter32(.25, 0), float32(math.NaN())} {
			for _, y := range []float32{-.5, math.Nextafter32(-.5, 0), float32(math.Inf(-1))} {
				v[TransitionDimStart+i], v[SketchDimStart+i] = x, y
				want := float32(sigmoid64(m.margin(v[:])))
				if got := m.probability(v[:]); math.Float32bits(got) != math.Float32bits(want) {
					t.Fatalf("got %g want %g", got, want)
				}
			}
		}
	}
	// One deeper tree disqualifies the whole block.
	nodes := m.trees[7]
	for range 2 {
		j := len(nodes)
		nodes[j-1] = httpParamNode{feature: 59, left: uint8(j), right: uint8(j + 1)}
		nodes = append(nodes, leaf(.75), leaf(-.75))
	}
	m.trees[7] = nodes
	if compileHTTPBlocks(m.trees, 3) != nil {
		t.Fatal("depth-four split lost")
	}
}

func TestRankGridExact(t *testing.T) {
	m, err := DefaultHTTPRegionRanker()
	if err != nil {
		t.Fatal(err)
	}
	var v [88]float32
	var grids int
	for _, b := range m.bands {
		if b.grid == nil {
			continue
		}
		grids++
		v[DimSymbolDensity] = b.through
		var edges [3][]float32
		for i, cuts := range b.grid.cuts {
			edges[i] = []float32{0, float32(math.NaN())}
			for _, cut := range cuts[:2] {
				edges[i] = append(edges[i], math.Nextafter32(cut, 0), cut, math.Nextafter32(cut, float32(math.Inf(1))))
			}
		}
		for _, x := range edges[0] {
			v[DimNumericPurity] = x
			for _, y := range edges[1] {
				v[DimPayloadLenLog] = y
				for _, z := range edges[2] {
					v[DimCaseFlipRate] = z
					got, ok := m.tryBandRank(v[:], false)
					want := float32(sigmoid64(m.margin(v[:])))
					if !ok || math.Float32bits(got) != math.Float32bits(want) {
						t.Fatalf("band %g at %g/%g/%g: got %g (%v), want %g", b.through, x, y, z, got, ok, want)
					}
				}
			}
		}
	}
	if grids == 0 {
		t.Fatal("no compiled grid")
	}
}

func TestRankGridDeferredBranch(t *testing.T) {
	leaf := func(x float64) httpParamNode { return httpParamNode{feature: httpParamLeaf, value: x} }
	// A spectrum read occurs only on a secondary axis's right branch.
	tree := []httpParamNode{
		{feature: DimPayloadLenLog, value: .25, left: 1, right: 2}, leaf(-1),
		{feature: SketchDimStart, value: .5, left: 3, right: 4}, leaf(0), leaf(1),
	}
	m := &HTTPRegionRanker{httpForest: httpForest{width: 88, trees: [][]httpParamNode{tree}}}
	m.bands = compileRankBands(&m.httpForest)
	var v [88]float32
	v[DimPayloadLenLog] = 1
	if _, ok := m.tryBandRank(v[:], true); ok || m.bands[0].grid == nil {
		t.Fatal("read an unavailable sketch")
	}
	v[SketchDimStart] = 1
	if _, ok := m.tryBandRank(v[:], false); ok {
		t.Fatal("ignored a right-branch guard")
	}
	// A negative guard off the original path cannot use the zero representative.
	tree[2].value = -.5
	bands := compileRankBands(&m.httpForest)
	if len(bands) != 1 || bands[0].grid != nil {
		t.Fatal("lost original band fallback")
	}
	tree[2].value = .5
	for _, x := range []float64{.5, .75} {
		m.trees = append(m.trees, []httpParamNode{{feature: DimPayloadLenLog, value: x, left: 1, right: 2}, leaf(1), leaf(-1)})
	}
	bands = compileRankBands(&m.httpForest)
	if len(bands) != 1 || bands[0].grid != nil {
		t.Fatal("more than two axis cuts")
	}
}
