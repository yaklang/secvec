//go:build minirehs_regions

package secvec_tests

import (
	"math"
	"math/rand"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestHTTPSelectedPeaks(t *testing.T) {
	r := rand.New(rand.NewSource(701))
	for trial := 0; trial < 512; trial++ {
		var dims []int
		var mask [248]bool
		for j := 0; j < trial%14; j++ {
			k := 60 + r.Intn(28)
			mask[k] = true
			dims = append(dims, k)
		}
		plan := secvec.SelectHTTPPeaks(dims)
		var ref, got secvec.HTTPGlobalVector
		for n := 0; n < 16; n++ {
			var v secvec.PVec2x
			for j := range v {
				v[j] = math.Float32frombits(r.Uint32())
			}
			risk := float32(n % 2)
			win := ragel.SyntaxWindow{End: 2, Quotes: 1}
			(*secvec.HTTPPeakSelection)(nil).Observe(&ref, &v, secvec.LocBody, risk, .4, win)
			plan.Observe(&got, &v, secvec.LocBody, risk, .4, win)
			for j, x := range ref {
				if j >= 60 && j < 88 && !mask[j] {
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
		m := secvec.RankForestSpec{Width: 248, Bias: r.Float64()*2 - 1}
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
			m.Trees = append(m.Trees, []secvec.RankNode{{Feature: feature, Left: 1, Right: 2}, {Feature: secvec.RankLeaf, Value: a}, {Feature: secvec.RankLeaf, Value: b}})
		}
		var input secvec.HTTPMultiReport
		input.Regions.Fields = make([]secvec.HTTPRegion, trial%6)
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
		full.ProjectPool()
		model := compileForest(t, m)
		want := referenceRankMargin(m, full.Vector[:])
		for _, cut := range []float64{-1e6, math.Nextafter(want, math.Inf(-1)), want, math.Nextafter(want, math.Inf(1)), 1e6} {
			c := model.Thresholds(cut, cut+float64(trial%3), false)
			layout := c.Layout()
			earliest := layout.First
			steps := layout.Steps
			got := input
			res := c.Request(&got, true)
			hit, high, n, sum := readThreshold(t, res)
			_, _, wantN, wantSum := readThreshold(t, c.Prefix(full.Vector[:], false))
			if hit != (want >= cut) || high != (want >= layout.High) || n < earliest || n != wantN || math.Float64bits(sum) != math.Float64bits(wantSum) {
				t.Fatalf("trial=%d cut=%g margin=%g prefix=%g vs %g exit=%d vs %d earliest=%d", trial, cut, want, sum, wantSum, n, wantN, earliest)
			}
			for i := range steps {
				if steps[i].Before < n {
					continue
				}
				for _, j := range steps[i].Dimensions {
					if got.Vector[128+int(j)] != 0 {
						t.Fatalf("trial=%d projected dimension %d before use", trial, j)
					}
				}
				if !c.ProjectStep(&got, i) {
					t.Fatal("missing step")
				}
			}
			if math.Float64bits(c.Resume(got.Vector[:], res)) != math.Float64bits(want) {
				t.Fatal("resumed score differs from reference")
			}
		}
	}
}

func TestHTTPFieldSteps(t *testing.T) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	paths := d.Thresholds()
	single := paths.Decision.Single()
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
		var slot secvec.HTTPValueProjection
		slot.Redirect, slot.Bare, slot.SQLEvidence = trial%3 == 0, trial%4 == 0, trial%7 == 0
		for j := range slot.Vector {
			slot.Vector[j] = math.Float32frombits(r.Uint32())
		}
		var field secvec.HTTPRegion
		for j := range field.Vector {
			field.Vector[j] = math.Float32frombits(r.Uint32())
		}
		field.Window.Quotes, field.Window.Controls = 7, 2
		ref := slot
		if !ref.Capture(&st, false) {
			t.Fatal("incomplete eager features")
		}
		if !slot.Capture(&st, true) {
			t.Fatal("incomplete deferred features")
		}
		for j := secvec.DimValueDigits; j < secvec.DimValueSlash; j++ {
			slot.Vector[j] = math.Float32frombits(0x7fc12345)
		}
		st = ragel.StreamStats{} // simulate a reused scanner lane
		full := ref.Review(&field)
		for _, c := range []*secvec.HTTPThresholdPlan{paths.Weak, single, paths.High, paths.Review} {
			var x secvec.HTTPReviewVector
			var region *secvec.HTTPRegion
			if c == paths.Review {
				region = &field
			} else {
				copy(x[:], slot.Vector[:])
			}
			layout := c.Layout()
			want, wh, wn, ws := readThreshold(t, c.Prefix(full[:], false))
			got, gh, gn, gs := readThreshold(t, c.ProjectValue(&x, &slot, region, true))
			if got != want || gh != wh || gn != wn || math.Float64bits(gs) != math.Float64bits(ws) {
				t.Fatalf("trial=%d width=%d prefix mismatch after %d vs %d", trial, layout.Forest.Width, gn, wn)
			}
			for _, tree := range layout.Forest.Trees {
				for _, node := range tree {
					if j := node.Feature; j != secvec.RankLeaf && math.Float32bits(x[j]) != math.Float32bits(full[j]) {
						t.Fatalf("trial=%d width=%d j=%d got=%x want=%x", trial, layout.Forest.Width, j, math.Float32bits(x[j]), math.Float32bits(full[j]))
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
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	stages := d.Thresholds()
	for _, pair := range []struct {
		plan  *secvec.HTTPThresholdPlan
		upper bool
	}{
		{stages.Request, false}, {stages.Request, true}, {stages.Weak, false}, {stages.Decision, false}, {stages.High, false}, {stages.Review, false}, {stages.Review, true},
	} {
		layout := pair.plan.Layout()
		cut, bounds := layout.Low, layout.LowBounds
		if pair.upper {
			cut, bounds = layout.High, layout.HighBounds
		}
		lo, hi := cut, cut
		for i := len(layout.Forest.Trees) - 1; i >= 0; i-- {
			b := bounds[i]
			prev := math.Nextafter(b.Lower, math.Inf(-1))
			for _, n := range layout.Forest.Trees[i] {
				if n.Feature != secvec.RankLeaf {
					continue
				}
				if !(prev+n.Value < lo && b.Upper+n.Value >= hi) {
					t.Fatalf("width=%d cut=%g tree=%d invalid exit for leaf=%g", layout.Forest.Width, cut, i, n.Value)
				}
			}
			lo, hi = b.Lower, b.Upper
		}
	}
}

// Verify every branch, including those not visited by the sample inputs.
// Use the sparse request plan even if a dense fold was cheaper at startup.
func TestHTTPProjectionReadiness(t *testing.T) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	stages := d.Thresholds()
	for _, c := range []*secvec.HTTPThresholdPlan{stages.Request, stages.Weak, stages.Decision, stages.High, stages.Review} {
		layout := c.Layout()
		w := layout.Forest.Width
		ready := make([]bool, w)
		steps := layout.Steps
		if c == stages.Request {
			for i := range ready[:128] {
				ready[i] = true
			}
		} else if c != stages.Review {
			for i := range ready {
				ready[i] = i < secvec.DimValueDigits || i >= secvec.DimValueSlash
			}
		}
		for i, tree := range layout.Forest.Trees {
			if i%8 == 0 && len(steps) != 0 && steps[0].Before == i {
				s := steps[0]
				steps = steps[1:]
				if s.Window {
					for j := 176; j < 184; j++ {
						ready[j] = true
					}
				}
				{
					for j := range ready {
						if s.UpdatesReview(j) {
							// A value copy invalidates any postponed ratios.
							ready[j] = j < secvec.DimValueDigits || j >= secvec.DimValueSlash
						}
					}
				}
				for _, dim := range s.Dimensions {
					j := int(dim)
					if c == stages.Request {
						j += 128
					}
					if ready[j] {
						t.Fatalf("width=%d tree=%d duplicate projection of %d", w, i, j)
					}
					ready[j] = true
				}
			}
			for _, n := range tree {
				if n.Feature != secvec.RankLeaf && !ready[n.Feature] {
					t.Fatalf("width=%d tree=%d read before projection of %d", w, i, n.Feature)
				}
			}
		}
		if len(steps) != 0 {
			t.Fatalf("width=%d unused steps=%d", w, len(steps))
		}
	}
}
