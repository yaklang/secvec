//go:build minirehs_regions

package secvec

import (
	"fmt"
	"math"
	"math/rand"
	"testing"

	"github.com/yaklang/secvec/internal/featureplan"
)

func TestHTTPLevelTrees(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	f := d.filter
	rng := rand.New(rand.NewSource(576))
	for _, pair := range [][2]*httpTreeCut{{&f.request, &f.highRequest}, {&f.decision, &f.high}, {&d.low, &d.high}} {
		c, h := pair[0], pair[1]
		m := c.forest
		if len(c.levels) == 0 {
			t.Fatal("missing depth-five tables")
		}
		blocks := c.levels
		a, b := *c, *h
		a.levels, b.levels = nil, nil
		v := make([]float32, m.width)
		for n := 0; n < 256; n++ {
			for j := range v {
				switch n {
				case 0:
					v[j] = 0
				case 1:
					v[j] = float32(math.NaN())
				case 2:
					v[j] = float32(math.Inf(1))
				case 3:
					v[j] = float32(math.Inf(-1))
				default:
					v[j] = rng.Float32()*2 - 1
				}
			}
			// Include adjacent thresholds and the exact upper endpoint.
			for j := range m.trees {
				ns := m.trees[j]
				node := ns[rng.Intn(len(ns))]
				if node.feature != httpParamLeaf && n > 3 {
					x := httpSplitFloor(node.value)
					if j%2 != 0 {
						x = math.Nextafter32(x, float32(math.Inf(1)))
					}
					v[node.feature] = x
				}
			}
			sum := m.bias
			for j := range blocks {
				ref := sum
				for _, tree := range m.trees[8*j : 8*(j+1)] {
					ref += httpLeaf(tree, v)
				}
				sum = blocks[j].Add5(sum, v)
				if math.Float64bits(sum) != math.Float64bits(ref) {
					t.Fatalf("block %d case %d changed margin", j, n)
				}
			}
			got, confident, count, prefix := c.testPrefix(v, h)
			if c == &f.request {
				var r HTTPMultiReport
				copy(r.Vector[:], v)
				hit, high, stopped, margin := f.testRequest(&r, nil)
				if hit != got || high != confident || stopped != count || math.Float64bits(margin) != math.Float64bits(prefix) {
					t.Fatalf("first possible exit %d changed request prefix for case %d", f.pool.first, n)
				}
			}
			if full := c.completeMargin(v, count, prefix); math.Float64bits(full) != math.Float64bits(sum) {
				t.Fatalf("resuming at tree %d changed margin for case %d", count, n)
			}
			if want, hi, trees := a.test(v, &b); got != want || confident != hi || count != trees {
				t.Fatalf("exit changed for case %d at %d vs %d", n, count, trees)
			}
		}
	}
}

func TestHTTPLevelTreeCustomDepth(t *testing.T) {
	leaf := httpParamNode{feature: httpParamLeaf, value: 1}
	branch := []httpParamNode{leaf}
	for i := 0; i < 6; i++ {
		n := len(branch)
		branch[n-1] = httpParamNode{left: uint8(n), right: uint8(n + 1), feature: 0, value: 0.1}
		branch = append(branch, leaf, leaf)
	}
	trees := make([][]httpParamNode, 8)
	for i := range trees {
		trees[i] = branch
	}
	if compileHTTPTreeBlocks(trees) != nil {
		t.Fatal("accepted deep unbalanced model")
	}
	for i := range trees {
		trees[i] = []httpParamNode{leaf}
	}
	if compileHTTPTreeBlocks(trees[:7]) != nil || compileHTTPTreeBlocks(make([][]httpParamNode, 264)) != nil {
		t.Fatal("expected bounded fallback")
	}
	m := &httpForest{trees: trees, width: 8}
	cut := makeHTTPTreeCut(m, 8)
	cut.levels = compileHTTPTreeBlocks(trees)
	if got, hi, _ := cut.test(nil, &cut); !got || !hi {
		t.Fatal("constant tree should not read a missing vector")
	}
}

func TestHTTPResumeCustomForest(t *testing.T) {
	// Nine trees force the general path. Reassociating the suffix with
	// the prefix would lose the last leaf at the zero-tree exit.
	m := &httpForest{width: 1, bias: 1 << 54}
	for _, x := range []float64{0, 0, 0, 0, 0, 0, 0, -1 << 54, 1} {
		m.trees = append(m.trees, []httpParamNode{{feature: httpParamLeaf, value: x}})
	}
	for _, threshold := range []float64{-100, 0, 1, 2, 100} {
		c := makeHTTPTreeCut(m, threshold)
		hit, high, n, sum := c.testPrefix(nil, &c)
		if hit != (threshold <= 1) || high != hit || c.completeMargin(nil, n, sum) != m.margin(nil) {
			t.Fatalf("cut %g, stopped after %d", threshold, n)
		}
	}
}

func BenchmarkHTTPThresholdTraversal(b *testing.B) {
	f, err := DefaultHTTPFilter()
	if err != nil {
		b.Fatal(err)
	}
	c, h := f.request, f.highRequest
	var data [256]HTTPMultiVector
	rng := rand.New(rand.NewSource(577))
	for i := range data {
		for j := range data[i] {
			if rng.Intn(8) == 0 {
				data[i][j] = rng.Float32()
			}
		}
	}
	for _, mode := range []string{"levels", "general"} {
		if mode == "general" {
			c.levels, h.levels = nil, nil
		}
		b.Run(mode, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				c.test(data[i&255][:], &h)
			}
		})
	}
}

func TestHTTPPoolPlan(t *testing.T) {
	f, err := DefaultHTTPFilter()
	if err != nil {
		t.Fatal(err)
	}
	p := featureplan.Compile(len(HTTPMultiVector{}), f.request.forest.trees, splitFeature)
	steps := poolSteps(p, f.request.firstPossibleExit(&f.highRequest))
	rng := rand.New(rand.NewSource(71))
	for n := 0; n <= 64; n++ {
		var r HTTPMultiReport
		r.Regions.Fields = make([]HTTPRegion, n)
		for j := range r.Regions.Fields {
			field := &r.Regions.Fields[j]
			field.Identifier = j%7 == 0
			field.Rank = rng.Float32()
			field.Window.Quotes = 4
			for k := range field.Vector {
				field.Vector[k] = rng.Float32()*2 - 1
			}
			if n%5 == 0 {
				field.Vector[(j*7)%120] = float32(math.NaN())
			}
		}
		ref := r
		ref.pool()
		h, c, count, s := f.request.testPooledPrefix(r.Vector[:], &f.highRequest, &r, steps)
		wh, wc, wn, ws := f.request.testPrefix(ref.Vector[:], &f.highRequest)
		if h != wh || c != wc || count != wn || s != ws {
			t.Fatalf("prefix mismatch on %d fields", n)
		}
		for i := range steps {
			if steps[i].before >= count {
				steps[i].apply(&r)
			}
		}
		if got := f.request.completeMargin(r.Vector[:], count, s); math.Float64bits(got) != math.Float64bits(f.request.forest.margin(ref.Vector[:])) {
			t.Fatal("pooled resumption changed exact score")
		}
		for _, tree := range f.request.forest.trees {
			for _, node := range tree {
				k := node.feature
				if k != httpParamLeaf && math.Float32bits(r.Vector[k]) != math.Float32bits(ref.Vector[k]) {
					t.Fatalf("fields=%d coordinate=%d", n, k)
				}
			}
		}
	}
}

func BenchmarkRequestPoolPlan(b *testing.B) {
	f, err := DefaultHTTPFilter()
	if err != nil {
		b.Fatal(err)
	}
	p := featureplan.Compile(len(HTTPMultiVector{}), f.request.forest.trees, splitFeature)
	steps := poolSteps(p, f.request.firstPossibleExit(&f.highRequest))
	for _, n := range []int{4, 32} {
		var r HTTPMultiReport
		r.Regions.Fields = make([]HTTPRegion, n)
		for _, method := range []string{"full", "prefix", "both"} {
			b.Run(fmt.Sprintf("%d/%s", n, method), func(b *testing.B) {
				for i := 0; i < b.N; i++ {
					clear(r.Vector[128:])
					if method == "full" {
						r.pool()
					} else {
						steps[0].apply(&r)
						if method == "both" {
							for k := 1; k < len(steps); k++ {
								steps[k].apply(&r)
							}
						}
					}
				}
			})
		}
	}
}
