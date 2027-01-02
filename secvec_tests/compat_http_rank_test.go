//go:build minirehs_regions

package secvec_tests

import (
	"math"
	"math/rand"
	"testing"

	"github.com/yaklang/secvec"
)

func TestRankBandsExact(t *testing.T) {
	m, err := secvec.DefaultHTTPRegionRanker()
	if err != nil {
		t.Fatal(err)
	}
	layout := m.Layout()
	if len(layout.Bands) < 2 {
		t.Fatal("density partition not exercised")
	}
	var v [88]float32
	check := func() {
		t.Helper()
		if rankRead(t, m, v[:], false).CanDefer {
			for _, tree := range layout.Trees {
				n := tree[0]
				for n.Feature != secvec.RankLeaf {
					if n.Feature >= secvec.TransitionDimStart && n.Feature < secvec.SketchDimStart+secvec.SketchDimCount {
						t.Fatalf("visited deferred feature %d", n.Feature)
					}
					if float64(v[n.Feature]) <= n.Value {
						n = tree[n.Left]
					} else {
						n = tree[n.Right]
					}
				}
			}
		}
		want := float32(rankSigmoid(rankRead(t, m, v[:], false).Margin))
		if got := rankRead(t, m, v[:], false).Score; math.Float32bits(got) != math.Float32bits(want) {
			t.Fatalf("rank changed: %g want %g", got, want)
		}
	}
	for _, b := range layout.Bands {
		clear(v[:])
		v[secvec.DimSymbolDensity] = b.Through
		check()
		if b.Score != rankRead(t, m, v[:], false).Score {
			t.Fatal("band edge")
		}
		for _, g := range b.Guards {
			for _, x := range []float32{g.Upper, math.Nextafter32(g.Upper, float32(math.Inf(-1))), math.Nextafter32(g.Upper, float32(math.Inf(1))), float32(math.NaN())} {
				v[g.Feature] = x
				check()
			}
			v[g.Feature] = 0
		}
	}
	for _, tree := range layout.Trees {
		for _, n := range tree {
			if n.Feature == secvec.RankLeaf {
				continue
			}
			clear(v[:])
			x := secvec.RankSplit(n.Value)
			for _, a := range []float32{x, math.Nextafter32(x, float32(math.Inf(1))), float32(math.Inf(-1)), float32(math.NaN())} {
				v[n.Feature] = a
				check()
			}
		}
	}
	rng := rand.New(rand.NewSource(73))
	for i := 0; i < 10000; i++ {
		clear(v[:])
		v[secvec.DimSymbolDensity] = rng.Float32()
		for j := 0; j < i%33; j++ {
			v[rng.Intn(len(v))] = rng.Float32()*2 - 1
		}
		check()
	}
}

func TestRankDeferralBoundaries(t *testing.T) {
	leaf := secvec.RankNode{Feature: secvec.RankLeaf}
	branch := func(feature uint16, cut float64) []secvec.RankNode {
		return []secvec.RankNode{
			{Feature: secvec.DimBracketNesting, Left: 1, Right: 2, Value: cut}, leaf,
			{Feature: feature, Left: 3, Right: 4}, leaf, leaf,
		}
	}
	below := math.Nextafter(.5, 0)
	trees := [][]secvec.RankNode{
		branch(secvec.TransitionDimStart, .5), branch(secvec.SketchDimStart, below),
	}
	m := loadRegionRanker(t, 0, trees)
	var v [88]float32
	v[secvec.DimBracketNesting] = secvec.RankSplit(below)
	if len(m.Layout().Deferred) != 1 || !rankRead(t, m, v[:], false).CanDefer {
		t.Fatal("lost inclusive floor or repeated guard")
	}
	for _, x := range []float32{.5, float32(math.Inf(1)), float32(math.NaN())} {
		v[secvec.DimBracketNesting] = x
		if rankRead(t, m, v[:], false).CanDefer {
			t.Fatal("unproven right branch", x)
		}
	}
	// Put the dependent split on a left branch in just one tree.
	clear(v[:])
	root := &trees[1][0]
	root.Left, root.Right = root.Right, root.Left
	m = loadRegionRanker(t, 0, trees)
	if rankRead(t, m, v[:], false).CanDefer {
		t.Fatal("dependency on left path was ignored")
	}
	trees = [][]secvec.RankNode{branch(secvec.DimBracketNesting, .5)}
	m = loadRegionRanker(t, 0, trees)
	if !rankRead(t, m, v[:], false).CanDefer {
		t.Fatal("independent forest still required the spectrum")
	}
}

func TestRankBandCustomModels(t *testing.T) {
	leaf := func(x float64) secvec.RankNode { return secvec.RankNode{Feature: secvec.RankLeaf, Value: x} }
	for _, threshold := range []float64{math.Nextafter(.5, 0), math.Nextafter(.5, 1), math.SmallestNonzeroFloat64, -.25} {
		x := secvec.RankSplit(threshold)
		if float64(x) > threshold || float64(math.Nextafter32(x, float32(math.Inf(1)))) <= threshold {
			t.Fatal("non-representable split", threshold)
		}
		trees := [][]secvec.RankNode{
			{{Feature: secvec.DimSymbolDensity, Left: 1, Right: 2, Value: threshold}, leaf(-1), leaf(1)},
			{{Feature: 2, Left: 1, Right: 2, Value: threshold}, leaf(0), leaf(2)},
		}
		m := loadRegionRanker(t, 0, trees)
		if (m.Layout().Bands == nil) != (threshold < 0) {
			t.Fatal("fallback")
		}
		for _, a := range []float32{x, .5, math.Nextafter32(x, 1)} {
			for _, b := range []float32{x, .5, math.Nextafter32(x, 1)} {
				var v [88]float32
				v[secvec.DimSymbolDensity], v[2] = a, b
				want := float32(rankSigmoid(rankRead(t, m, v[:], false).Margin))
				if rankValue(t, m, v[:], 0) != want*want {
					t.Fatal("custom rank")
				}
			}
		}
	}
	var empty secvec.HTTPRegionRanker
	if rankValue(t, &empty, nil, .5) != .5 {
		t.Fatal("zero ranker")
	}
}

func BenchmarkHTTPRank(b *testing.B) {
	m, err := secvec.DefaultHTTPRegionRanker()
	if err != nil {
		b.Fatal(err)
	}

	var prefixes [256][88]float32
	for i := range prefixes {
		prefixes[i][secvec.DimSymbolDensity] = float32(i%32) / 64
		if i%9 == 0 {
			prefixes[i][secvec.DimPrimSQLDML] = 1
		}
	}
	for _, r := range []struct {
		name string
		full bool
	}{{"full", true}, {"bands", false}} {
		b.Run(r.name, func(b *testing.B) {
			var acc float32
			for i := 0; i < b.N; i++ {
				v, ok := m.RankPrefix(prefixes[i&255][:], .1, r.full)
				if !ok {
					b.Fatal("missing prefix")
				}
				acc += v
			}
			if acc <= 0 {
				b.Fatal(acc)
			}
		})
	}
}

func TestShallowRankMiddleFeatures(t *testing.T) {
	var trees [][]secvec.RankNode
	leaf := func(v float64) secvec.RankNode { return secvec.RankNode{Feature: secvec.RankLeaf, Value: v} }
	for i := 0; i < 8; i++ {
		trees = append(trees, []secvec.RankNode{
			{Feature: uint16(secvec.TransitionDimStart + i), Left: 1, Right: 2, Value: math.Nextafter(.25, 0)},
			leaf(float64(i) / 31),
			{Feature: uint16(secvec.SketchDimStart + i), Left: 3, Right: 4, Value: -.5},
			leaf(-.31), leaf(.49),
		})
	}
	m := loadRegionRanker(t, 1.0/7, trees)
	if m.Layout().ShallowBlocks != 1 {
		t.Fatal("shallow ranker not compiled")
	}
	var v [88]float32
	for i := range trees {
		for _, x := range []float32{.25, math.Nextafter32(.25, 0), float32(math.NaN())} {
			for _, y := range []float32{-.5, math.Nextafter32(-.5, 0), float32(math.Inf(-1))} {
				v[secvec.TransitionDimStart+i], v[secvec.SketchDimStart+i] = x, y
				want := float32(rankSigmoid(rankRead(t, m, v[:], false).Margin))
				if got := rankRead(t, m, v[:], false).FullScore; math.Float32bits(got) != math.Float32bits(want) {
					t.Fatalf("got %g want %g", got, want)
				}
			}
		}
	}
	// One deeper tree disqualifies the whole block.
	nodes := trees[7]
	for range 2 {
		j := len(nodes)
		nodes[j-1] = secvec.RankNode{Feature: 59, Left: uint8(j), Right: uint8(j + 1)}
		nodes = append(nodes, leaf(.75), leaf(-.75))
	}
	trees[7] = nodes
	if loadRegionRanker(t, 1.0/7, trees).Layout().ShallowCompiled {
		t.Fatal("depth-four split lost")
	}
}

func TestRankGridExact(t *testing.T) {
	m, err := secvec.DefaultHTTPRegionRanker()
	if err != nil {
		t.Fatal(err)
	}
	var v [88]float32
	layout := m.Layout()
	var grids int
	for _, b := range layout.Bands {
		if b.Grid == nil {
			continue
		}
		grids++
		v[secvec.DimSymbolDensity] = b.Through
		var edges [3][]float32
		for i, cuts := range *b.Grid {
			edges[i] = []float32{0, float32(math.NaN())}
			for _, cut := range cuts[:2] {
				edges[i] = append(edges[i], math.Nextafter32(cut, 0), cut, math.Nextafter32(cut, float32(math.Inf(1))))
			}
		}
		for _, x := range edges[0] {
			v[secvec.DimNumericPurity] = x
			for _, y := range edges[1] {
				v[secvec.DimPayloadLenLog] = y
				for _, z := range edges[2] {
					v[secvec.DimCaseFlipRate] = z
					got, ok := rankBandRead(t, m, v[:], false)
					want := float32(rankSigmoid(rankRead(t, m, v[:], false).Margin))
					if !ok || math.Float32bits(got) != math.Float32bits(want) {
						t.Fatalf("band %g at %g/%g/%g: got %g (%v), want %g", b.Through, x, y, z, got, ok, want)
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
	leaf := func(x float64) secvec.RankNode { return secvec.RankNode{Feature: secvec.RankLeaf, Value: x} }
	// A spectrum read occurs only on a secondary axis's right branch.
	tree := []secvec.RankNode{
		{Feature: secvec.DimPayloadLenLog, Value: .25, Left: 1, Right: 2}, leaf(-1),
		{Feature: secvec.SketchDimStart, Value: .5, Left: 3, Right: 4}, leaf(0), leaf(1),
	}
	trees := [][]secvec.RankNode{tree}
	m := loadRegionRanker(t, 0, trees)
	var v [88]float32
	v[secvec.DimPayloadLenLog] = 1
	if _, ok := rankBandRead(t, m, v[:], true); ok || m.Layout().Bands[0].Grid == nil {
		t.Fatal("read an unavailable sketch")
	}
	v[secvec.SketchDimStart] = 1
	if _, ok := rankBandRead(t, m, v[:], false); ok {
		t.Fatal("ignored a right-branch guard")
	}
	// A negative guard off the original path cannot use the zero representative.
	tree[2].Value = -.5
	bands := loadRegionRanker(t, 0, trees).Layout().Bands
	if len(bands) != 1 || bands[0].Grid != nil {
		t.Fatal("lost original band fallback")
	}
	tree[2].Value = .5
	for _, x := range []float64{.5, .75} {
		trees = append(trees, []secvec.RankNode{{Feature: secvec.DimPayloadLenLog, Value: x, Left: 1, Right: 2}, leaf(1), leaf(-1)})
	}
	bands = loadRegionRanker(t, 0, trees).Layout().Bands
	if len(bands) != 1 || bands[0].Grid != nil {
		t.Fatal("more than two axis cuts")
	}
}
