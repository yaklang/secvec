//go:build minirehs_regions

package secvec

import (
	"math"
	"math/rand"
	"testing"
)

func TestCommittedRankSparseIdentity(t *testing.T) {
	m, err := DefaultHTTPRegionRanker()
	if err != nil {
		t.Fatal(err)
	}
	if len(m.sparseZero) == 0 || len(m.sparseZero) != len(m.trees) {
		t.Fatal("uncompiled sparse decisions")
	}
	var v [88]float32
	check := func(priority float32) {
		a := m.sparsePriority(v[:], priority)
		b := m.rank(v[:], priority)
		c := regionPriority(float32(sigmoid64(m.margin(v[:]))), priority)
		if math.Float32bits(a) != math.Float32bits(b) || math.Float32bits(a) != math.Float32bits(c) {
			t.Fatalf("sparse=%08x full=%08x scalar=%08x", math.Float32bits(a), math.Float32bits(b), math.Float32bits(c))
		}
	}
	rng := rand.New(rand.NewSource(72851))
	for i := 0; i < 1024; i++ {
		for j := range v {
			v[j] = 0
			if rng.Intn(89) < i%89 {
				v[j] = rng.Float32()*2 - 1
			}
		}
		check(rng.Float32())
	}
	clear(v[:])
	for _, tree := range m.trees {
		for _, k := range tree {
			if k.feature == httpParamLeaf {
				continue
			}
			x := float32(k.value)
			for _, y := range []float32{0, math.Float32frombits(1 << 31), math.Nextafter32(x, -1), x, math.Nextafter32(x, 1), float32(math.Inf(-1)), float32(math.Inf(1)), float32(math.NaN())} {
				v[k.feature] = y
				check(0.5)
			}
			v[k.feature] = 0
		}
	}
}
