//go:build minirehs_regions

package secvec_tests

import (
	"math"
	"math/rand"
	"testing"

	"github.com/yaklang/secvec"
)

func TestRequestPrefix(t *testing.T) {
	f, err := secvec.DefaultHTTPFilter()
	if err != nil {
		t.Fatal(err)
	}
	path := f.Thresholds().Request
	if path.Layout().Eager {
		if path.Layout().HasPrefix {
			t.Fatal("eager traversal used shortcut")
		}
		return
	}
	testRequestGuards(t, path)
	// On the zero path, coordinate 3 has both lower and upper bounds;
	// the other test uses the encoding fit coordinate in the right branch.
	m := secvec.RankForestSpec{Width: len(secvec.HTTPMultiVector{}), Bias: .01}
	for j := 0; j < 16; j++ {
		delta := float64(j) * .001
		m.Trees = append(m.Trees, []secvec.RankNode{
			{Feature: 3, Value: .1 + delta, Left: 1, Right: 2},
			{Feature: 3, Value: -.2 + delta, Left: 3, Right: 4},
			{Feature: secvec.RankLeaf, Value: 1.2},
			{Feature: secvec.RankLeaf, Value: -.85},
			{Feature: 128 + secvec.DimHTTPParamEncodingFit, Value: .6 + delta, Left: 5, Right: 6},
			{Feature: secvec.RankLeaf, Value: -.51},
			{Feature: secvec.RankLeaf, Value: .02},
		})
	}
	model := compileForest(t, m)
	deferred := model.Thresholds(.2, .8, false)
	if deferred.Layout().HasPrefix {
		t.Fatal("deferred projection must run")
	}
	custom := model.Thresholds(.2, .8, true)
	layout := custom.Layout()
	if !layout.HasPrefix || len(layout.Guards) != 3 {
		t.Fatal("failed to intersect repeated bounds")
	}
	testRequestGuards(t, custom)
}

func testRequestGuards(t *testing.T, f *secvec.HTTPThresholdPlan) {
	t.Helper()
	var x secvec.HTTPMultiVector
	x[128+secvec.DimHTTPParamEncodingFit] = 1
	if !f.Layout().HasPrefix || !f.Matches(&x) {
		t.Fatal("missing encoding fit path")
	}
	var matches, misses int
	check := func(v secvec.HTTPMultiVector) {
		r := secvec.HTTPMultiReport{Vector: v}
		if f.Matches(&v) {
			matches++
		} else {
			misses++
		}
		result := f.Request(&r, false)
		h, c, n, sum := readThreshold(t, result)
		wh, wc, wn, ws := readThreshold(t, f.Prefix(v[:], true))
		if h != wh || c != wc || n != wn || math.Float64bits(sum) != math.Float64bits(ws) {
			t.Fatalf("exit %v %v %d %g, expected %v %v %d %g", h, c, n, sum, wh, wc, wn, ws)
		}
		if got, want := f.Resume(v[:], result), f.Margin(v[:]); math.Float64bits(got) != math.Float64bits(want) {
			t.Fatalf("complete score %g, expected %g", got, want)
		}
	}
	check(x)
	for _, g := range f.Layout().Guards {
		for _, a := range []float32{0, math.Float32frombits(1 << 31), g.Cut, math.Nextafter32(g.Cut, float32(math.Inf(1))), math.Nextafter32(g.Cut, float32(math.Inf(-1))), float32(math.Inf(1)), float32(math.Inf(-1)), float32(math.NaN())} {
			v := x
			v[g.Feature] = a
			check(v)
		}
	}
	rng := rand.New(rand.NewSource(763))
	for i := 0; i < 1024; i++ {
		v := x
		for j := 0; j < i%28; j++ {
			v[rng.Intn(len(v))] = math.Float32frombits(rng.Uint32())
		}
		check(v)
	}
	if matches < 2 || misses == 0 {
		t.Fatalf("insufficient path coverage %d, %d", matches, misses)
	}
}
