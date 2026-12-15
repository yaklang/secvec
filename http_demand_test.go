//go:build minirehs_regions

package secvec

import (
	"math"
	"math/rand"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/featureplan"
)

func TestHTTPSelectedPeaks(t *testing.T) {
	r := rand.New(rand.NewSource(701))
	for trial := 0; trial < 512; trial++ {
		mask := featureplan.New(248)
		for j := 0; j < trial%14; j++ {
			mask.Set(60 + r.Intn(28))
		}
		plan := planHTTPPeaks(mask)
		var ref, got HTTPGlobalVector
		for n := 0; n < 16; n++ {
			var v PVec2x
			for j := range v {
				v[j] = math.Float32frombits(r.Uint32())
			}
			risk := float32(n % 2)
			win := ragel.SyntaxWindow{End: 2, Quotes: 1}
			ref.observe(&v, LocBody, risk, .4, win)
			got.observeSelected(&v, LocBody, risk, .4, win, plan)
			for j, x := range ref {
				if j >= 60 && j < 88 && !mask.Has(j) {
					continue
				}
				if math.Float32bits(x) != math.Float32bits(got[j]) {
					t.Fatalf("trial=%d field=%d peak=%d got=%x want=%x", trial, n, j, math.Float32bits(got[j]), math.Float32bits(x))
				}
			}
		}
	}
}

// Exercise exact ties, adjacent cuts and a tail shorter than a block.
// Check the score separately because the operating-point test need only
// return a prefix, even if the caller will subsequently request the score.
func TestHTTPDecisionStart(t *testing.T) {
	r := rand.New(rand.NewSource(9801))
	for trial := 0; trial < 512; trial++ {
		m := &httpForest{width: 248, bias: r.Float64()*2 - 1}
		for j := 0; j < trial%64+1; j++ {
			feature := uint16(128 + r.Intn(120))
			if trial%2 == 0 {
				feature = uint16(176 + j%8)
			}
			a, b := r.NormFloat64(), r.NormFloat64()
			if j%3 == 0 {
				a *= 1e-14
				b *= 1e-14
			}
			m.trees = append(m.trees, []httpParamNode{{feature: feature, left: 1, right: 2}, {feature: httpParamLeaf, value: a}, {feature: httpParamLeaf, value: b}})
		}
		var input HTTPMultiReport
		input.Regions.Fields = make([]HTTPRegion, trial%6)
		for i := range input.Regions.Fields {
			f := &input.Regions.Fields[i]
			f.Rank = r.Float32()
			f.Identifier = i == 2
			f.Window.Quotes = 3
			for k := range f.Vector {
				edge := [...]float32{0, math.Float32frombits(1 << 31), float32(math.NaN()), float32(math.Inf(1)), float32(math.Inf(-1)), r.Float32() - .5}
				f.Vector[k] = edge[r.Intn(len(edge))]
			}
		}
		full := input
		full.pool()
		want := m.margin(full.Vector[:])
		for _, cut := range []float64{-1e6, math.Nextafter(want, math.Inf(-1)), want, math.Nextafter(want, math.Inf(1)), 1e6} {
			c, h := makeHTTPTreeCut(m, cut), makeHTTPTreeCut(m, cut+float64(trial%3))
			c.levels = compileHTTPTreeBlocks(m.trees)
			p := featureplan.Compile(m.width, m.trees, splitFeature)
			earliest := c.firstPossibleExit(&h)
			steps := poolSteps(p, earliest)
			got := input
			hit, high, n, sum := c.testPooledPrefix(got.Vector[:], &h, &got, steps)
			_, _, wantN, wantSum := c.testPrefix(full.Vector[:], &h)
			if hit != (want >= cut) || high != (want >= h.cut) || n < earliest || n != wantN || math.Float64bits(sum) != math.Float64bits(wantSum) {
				t.Fatalf("trial=%d cut=%g margin=%g prefix=%g vs %g exit=%d vs %d earliest=%d", trial, cut, want, sum, wantSum, n, wantN, earliest)
			}
			for i := range steps {
				if steps[i].before < n {
					continue
				}
				for _, j := range steps[i].dims {
					if got.Vector[128+int(j)] != 0 {
						t.Fatalf("trial=%d projected dimension %d before use", trial, j)
					}
				}
				steps[i].apply(&got)
			}
			if math.Float64bits(c.completeMargin(got.Vector[:], n, sum)) != math.Float64bits(want) {
				t.Fatal("resumed score differs from reference")
			}
		}
	}
}
