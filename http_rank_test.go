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
