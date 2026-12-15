//go:build minirehs_regions

package secvec

import (
	"math"
	"math/rand"
	"testing"

	"github.com/yaklang/secvec/internal/featureplan"
)

func TestRequestPrefix(t *testing.T) {
	f, err := DefaultHTTPFilter()
	if err != nil {
		t.Fatal(err)
	}
	if featureplan.Eager {
		if f.prefix != nil {
			t.Fatal("eager traversal used shortcut")
		}
		return
	}
	testRequestGuards(t, f)
	// On the zero path, coordinate 3 has both lower and upper bounds;
	// the other test uses the encoding fit coordinate in the right branch.
	m := &httpForest{width: len(HTTPMultiVector{}), bias: .01}
	for j := 0; j < 16; j++ {
		delta := float64(j) * .001
		m.trees = append(m.trees, []httpParamNode{
			{feature: 3, value: .1 + delta, left: 1, right: 2},
			{feature: 3, value: -.2 + delta, left: 3, right: 4},
			{feature: httpParamLeaf, value: 1.2},
			{feature: httpParamLeaf, value: -.85},
			{feature: 128 + DimHTTPParamEncodingFit, value: .6 + delta, left: 5, right: 6},
			{feature: httpParamLeaf, value: -.51},
			{feature: httpParamLeaf, value: .02},
		})
	}
	custom := &HTTPFilter{request: makeHTTPTreeCut(m, .2), highRequest: makeHTTPTreeCut(m, .8)}
	custom.request.levels = compileHTTPTreeBlocks(m.trees)
	if custom.compileRequestPrefix() != nil {
		t.Fatal("deferred projection must run")
	}
	custom.pool.dense = true
	custom.prefix = custom.compileRequestPrefix()
	if custom.prefix == nil || len(custom.prefix.guards) != 3 {
		t.Fatal("failed to intersect repeated bounds")
	}
	testRequestGuards(t, custom)
}

func testRequestGuards(t *testing.T, f *HTTPFilter) {
	t.Helper()
	var x HTTPMultiVector
	x[128+DimHTTPParamEncodingFit] = 1
	if f.prefix == nil || !f.prefix.matches(&x) {
		t.Fatal("missing encoding fit path")
	}
	var matches, misses int
	check := func(v HTTPMultiVector) {
		r := HTTPMultiReport{Vector: v}
		if f.prefix.matches(&v) {
			matches++
		} else {
			misses++
		}
		h, c, n, sum := f.testRequest(&r, nil)
		a, b := f.request, f.highRequest
		a.levels, b.levels = nil, nil
		wh, wc, wn, ws := a.testPrefix(v[:], &b)
		if h != wh || c != wc || n != wn || math.Float64bits(sum) != math.Float64bits(ws) {
			t.Fatalf("exit %v %v %d %g, expected %v %v %d %g", h, c, n, sum, wh, wc, wn, ws)
		}
		if got, want := f.request.completeMargin(v[:], n, sum), a.forest.margin(v[:]); math.Float64bits(got) != math.Float64bits(want) {
			t.Fatalf("complete score %g, expected %g", got, want)
		}
	}
	check(x)
	for _, g := range f.prefix.guards {
		for _, a := range []float32{0, math.Float32frombits(1 << 31), g.cut, math.Nextafter32(g.cut, float32(math.Inf(1))), math.Nextafter32(g.cut, float32(math.Inf(-1))), float32(math.Inf(1)), float32(math.Inf(-1)), float32(math.NaN())} {
			v := x
			v[g.feature] = a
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
