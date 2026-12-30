//go:build minirehs_regions

package secvec_tests

import (
	"fmt"
	"math"
	"math/rand"
	"testing"

	"github.com/yaklang/secvec"
)

func TestHTTPLevelTrees(t *testing.T) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	stages := d.Thresholds()
	rng := rand.New(rand.NewSource(576))
	for _, c := range []*secvec.HTTPThresholdPlan{stages.Request, stages.Decision, stages.Review} {
		layout := c.Layout()
		m := layout.Forest
		if layout.Levels == 0 {
			t.Fatal("missing depth-five tables")
		}
		v := make([]float32, m.Width)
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
			for j := range m.Trees {
				ns := m.Trees[j]
				node := ns[rng.Intn(len(ns))]
				if node.Feature != secvec.RankLeaf && n > 3 {
					x := secvec.RankSplit(node.Value)
					if j%2 != 0 {
						x = math.Nextafter32(x, float32(math.Inf(1)))
					}
					v[node.Feature] = x
				}
			}
			sum := m.Bias
			blocks := c.BlockMargins(v)
			if len(blocks) != layout.Levels {
				t.Fatal("incomplete block margins")
			}
			for j := range blocks {
				ref := sum
				for _, tree := range m.Trees[8*j : 8*(j+1)] {
					ref += referenceRankLeaf(tree, v)
				}
				sum = blocks[j]
				if math.Float64bits(sum) != math.Float64bits(ref) {
					t.Fatalf("block %d case %d changed margin", j, n)
				}
			}
			result := c.Prefix(v, false)
			got, confident, count, prefix := readThreshold(t, result)
			if c == stages.Request {
				var r secvec.HTTPMultiReport
				copy(r.Vector[:], v)
				hit, high, stopped, margin := readThreshold(t, c.Request(&r, false))
				if hit != got || high != confident || stopped != count || math.Float64bits(margin) != math.Float64bits(prefix) {
					t.Fatalf("first possible exit %d changed request prefix for case %d", layout.RequestFirst, n)
				}
			}
			if full := c.Resume(v, result); math.Float64bits(full) != math.Float64bits(sum) {
				t.Fatalf("resuming at tree %d changed margin for case %d", count, n)
			}
			if want, hi, trees, _ := readThreshold(t, c.Prefix(v, true)); got != want || confident != hi || count != trees {
				t.Fatalf("exit changed for case %d at %d vs %d", n, count, trees)
			}
		}
	}
}

func TestHTTPLevelTreeCustomDepth(t *testing.T) {
	leaf := secvec.RankNode{Feature: secvec.RankLeaf, Value: 1}
	branch := []secvec.RankNode{leaf}
	for i := 0; i < 6; i++ {
		n := len(branch)
		branch[n-1] = secvec.RankNode{Left: uint8(n), Right: uint8(n + 1), Feature: 0, Value: 0.1}
		branch = append(branch, leaf, leaf)
	}
	trees := make([][]secvec.RankNode, 8)
	for i := range trees {
		trees[i] = branch
	}
	if compileForest(t, secvec.RankForestSpec{Width: 8, Trees: trees}).Thresholds(8, 8, false).Layout().Levels != 0 {
		t.Fatal("accepted deep unbalanced model")
	}
	for i := range trees {
		trees[i] = []secvec.RankNode{leaf}
	}
	for _, n := range []int{7, 264} {
		bounded := make([][]secvec.RankNode, n)
		if n == 264 {
			if _, err := (secvec.RankForestSpec{Width: 8, Trees: bounded}).Compile(); err == nil {
				t.Fatal("empty trees were accepted")
			}
		}
		for i := range bounded {
			bounded[i] = trees[i%8]
		}
		if compileForest(t, secvec.RankForestSpec{Width: 8, Trees: bounded}).Thresholds(8, 8, false).Layout().Levels != 0 {
			t.Fatal("expected bounded fallback")
		}
	}
	cut := compileForest(t, secvec.RankForestSpec{Width: 8, Trees: trees}).Thresholds(8, 8, false)
	if got, hi, _, _ := readThreshold(t, cut.Prefix(nil, false)); !got || !hi {
		t.Fatal("constant tree should not read a missing vector")
	}
}

func TestHTTPResumeCustomForest(t *testing.T) {
	// Nine trees force the general path. Reassociating the suffix with
	// the prefix would lose the last leaf at the zero-tree exit.
	m := secvec.RankForestSpec{Width: 1, Bias: 1 << 54}
	for _, x := range []float64{0, 0, 0, 0, 0, 0, 0, -1 << 54, 1} {
		m.Trees = append(m.Trees, []secvec.RankNode{{Feature: secvec.RankLeaf, Value: x}})
	}
	for _, threshold := range []float64{-100, 0, 1, 2, 100} {
		c := compileForest(t, m).Thresholds(threshold, threshold, false)
		r := c.Prefix(nil, false)
		hit, high, n, _ := readThreshold(t, r)
		if hit != (threshold <= 1) || high != hit || c.Resume(nil, r) != c.Margin(nil) {
			t.Fatalf("cut %g, stopped after %d", threshold, n)
		}
	}
}

func BenchmarkHTTPThresholdTraversal(b *testing.B) {
	f, err := secvec.DefaultHTTPFilter()
	if err != nil {
		b.Fatal(err)
	}
	c := f.Thresholds().Request
	var data [256]secvec.HTTPMultiVector
	rng := rand.New(rand.NewSource(577))
	for i := range data {
		for j := range data[i] {
			if rng.Intn(8) == 0 {
				data[i][j] = rng.Float32()
			}
		}
	}
	for _, mode := range []string{"levels", "general"} {
		scalar := mode == "general"
		b.Run(mode, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				c.Prefix(data[i&255][:], scalar)
			}
		})
	}
}

func TestHTTPPoolPlan(t *testing.T) {
	f, err := secvec.DefaultHTTPFilter()
	if err != nil {
		t.Fatal(err)
	}
	cPlan := f.Thresholds().Request
	layout := cPlan.Layout()
	steps := layout.Steps
	rng := rand.New(rand.NewSource(71))
	for n := 0; n <= 64; n++ {
		var r secvec.HTTPMultiReport
		r.Regions.Fields = make([]secvec.HTTPRegion, n)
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
		ref.ProjectPool()
		res := cPlan.Request(&r, true)
		h, c, count, s := readThreshold(t, res)
		wh, wc, wn, ws := readThreshold(t, cPlan.Prefix(ref.Vector[:], false))
		if h != wh || c != wc || count != wn || s != ws {
			t.Fatalf("prefix mismatch on %d fields", n)
		}
		for i := range steps {
			if steps[i].Before >= count {
				cPlan.ProjectStep(&r, i)
			}
		}
		if got := cPlan.Resume(r.Vector[:], res); math.Float64bits(got) != math.Float64bits(cPlan.Margin(ref.Vector[:])) {
			t.Fatal("pooled resumption changed exact score")
		}
		for _, tree := range layout.Forest.Trees {
			for _, node := range tree {
				k := node.Feature
				if k != secvec.RankLeaf && math.Float32bits(r.Vector[k]) != math.Float32bits(ref.Vector[k]) {
					t.Fatalf("fields=%d coordinate=%d", n, k)
				}
			}
		}
	}
}

func BenchmarkRequestPoolPlan(b *testing.B) {
	f, err := secvec.DefaultHTTPFilter()
	if err != nil {
		b.Fatal(err)
	}
	cPlan := f.Thresholds().Request
	layout := cPlan.Layout()
	steps := layout.Steps
	for _, n := range []int{4, 32} {
		var r secvec.HTTPMultiReport
		r.Regions.Fields = make([]secvec.HTTPRegion, n)
		for _, method := range []string{"full", "prefix", "both"} {
			b.Run(fmt.Sprintf("%d/%s", n, method), func(b *testing.B) {
				for i := 0; i < b.N; i++ {
					clear(r.Vector[128:])
					if method == "full" {
						r.ProjectPool()
					} else {
						cPlan.ProjectStep(&r, 0)
						if method == "both" {
							for k := 1; k < len(steps); k++ {
								cPlan.ProjectStep(&r, k)
							}
						}
					}
				}
			})
		}
	}
}
