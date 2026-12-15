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

func TestHTTPFieldSteps(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	f := d.filter
	r := rand.New(rand.NewSource(306))
	for trial := 0; trial < 512; trial++ {
		var st ragel.StreamStats
		st.BytesTotal = 1 + r.Intn(1<<25)
		st.Digits, st.Alphas = r.Intn(st.BytesTotal), r.Intn(st.BytesTotal)
		st.HexChars, st.B64Chars = r.Intn(st.BytesTotal), r.Intn(st.BytesTotal)
		st.Uppers, st.Lowers = r.Intn(st.BytesTotal), r.Intn(st.BytesTotal)
		st.Spaces, st.HighBytes = r.Intn(st.BytesTotal), r.Intn(st.BytesTotal)
		for i := range st.Freq {
			st.Freq[i] = uint16(r.Uint32())
		}
		var slot httpValueSlot
		slot.redirect, slot.bare, slot.sqlEvidence = trial%3 == 0, trial%4 == 0, trial%7 == 0
		for j := range slot.vector {
			slot.vector[j] = math.Float32frombits(r.Uint32())
		}
		var field HTTPRegion
		for j := range field.Vector {
			field.Vector[j] = math.Float32frombits(r.Uint32())
		}
		field.Window.Quotes, field.Window.Controls = 7, 2
		ref := slot
		ref.vector.structure(&st, nil)
		slot.vector.structure(&st, &slot.counts)
		for j := DimValueDigits; j < DimValueSlash; j++ {
			slot.vector[j] = math.Float32frombits(0x7fc12345)
		}
		st = ragel.StreamStats{} // simulate a reused scanner lane
		var full HTTPReviewVector
		reviewAll.put(full[:], &ref, &field)
		for _, pair := range [][2]*httpTreeCut{{&f.weak, &f.weak}, {&f.decision, &f.decision}, {&f.high, &f.high}, {&d.low, &d.high}} {
			c, h := pair[0], pair[1]
			var x HTTPReviewVector
			from := httpFeatureSource{slot: &slot}
			if c == &d.low {
				from.region = &field
			} else {
				copy(x[:], slot.vector[:])
			}
			want, wh, wn, ws := c.testPrefix(full[:], h)
			got, gh, gn, gs := c.testProjectedPrefix(x[:], h, c.fields, from)
			if got != want || gh != wh || gn != wn || math.Float64bits(gs) != math.Float64bits(ws) {
				t.Fatalf("trial=%d width=%d prefix mismatch after %d vs %d", trial, c.forest.width, gn, wn)
			}
			for i := range c.fields {
				step := &c.fields[i]
				if step.before >= gn {
					step.project(x[:], from)
				}
			}
			for _, tree := range c.forest.trees {
				for _, node := range tree {
					if j := node.feature; j != httpParamLeaf && math.Float32bits(x[j]) != math.Float32bits(full[j]) {
						t.Fatalf("trial=%d width=%d j=%d got=%x want=%x", trial, c.forest.width, j, math.Float32bits(x[j]), math.Float32bits(full[j]))
					}
				}
			}
		}
	}
}

// The predecessor is the largest sum that can satisfy sum < lower.
// The upper boundary itself is the smallest sum that can satisfy >=.
// Rounded addition of a finite leaf is monotone, so checking these two
// endpoints for every leaf proves each step of the backward induction.
func TestHTTPExitIntervals(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	f := d.filter
	for _, c := range []*httpTreeCut{&f.request, &f.highRequest, &f.weak, &f.decision, &f.high, &d.low, &d.high} {
		lo, hi := c.cut, c.cut
		for i := len(c.forest.trees) - 1; i >= 0; i-- {
			b := c.bounds[i]
			prev := math.Nextafter(b.lower, math.Inf(-1))
			for _, n := range c.forest.trees[i] {
				if n.feature != httpParamLeaf {
					continue
				}
				if !(prev+n.value < lo && b.upper+n.value >= hi) {
					t.Fatalf("width=%d cut=%g tree=%d invalid exit for leaf=%g", c.forest.width, c.cut, i, n.value)
				}
			}
			lo, hi = b.lower, b.upper
		}
	}
}

// Verify every branch, including those not visited by the sample inputs.
// Use the sparse request plan even if a dense fold was cheaper at startup.
func TestHTTPProjectionReadiness(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	f := d.filter
	for _, c := range []*httpTreeCut{&f.request, &f.weak, &f.decision, &f.high, &d.low} {
		w := c.forest.width
		ready := make([]bool, w)
		steps := c.fields
		if c == &f.request {
			p := featureplan.Compile(w, c.forest.trees, splitFeature)
			steps = poolSteps(p, c.firstPossibleExit(&f.highRequest))
			for i := range ready[:128] {
				ready[i] = true
			}
		} else if c != &d.low {
			for i := range ready {
				ready[i] = i < DimValueDigits || i >= DimValueSlash
			}
		}
		for i, tree := range c.forest.trees {
			if i%8 == 0 && len(steps) != 0 && steps[0].before == i {
				s := steps[0]
				steps = steps[1:]
				if s.window {
					for j := 176; j < 184; j++ {
						ready[j] = true
					}
				}
				if s.review != 0 {
					for j := range ready {
						if s.review&reviewGroup(uint16(j)) != 0 {
							// A value copy invalidates any postponed ratios.
							ready[j] = j < DimValueDigits || j >= DimValueSlash
						}
					}
				}
				for _, dim := range s.dims {
					j := int(dim)
					if c == &f.request {
						j += 128
					}
					if ready[j] {
						t.Fatalf("width=%d tree=%d duplicate projection of %d", w, i, j)
					}
					ready[j] = true
				}
			}
			for _, n := range tree {
				if n.feature != httpParamLeaf && !ready[n.feature] {
					t.Fatalf("width=%d tree=%d read before projection of %d", w, i, n.feature)
				}
			}
		}
		if len(steps) != 0 {
			t.Fatalf("width=%d unused steps=%d", w, len(steps))
		}
	}
}
