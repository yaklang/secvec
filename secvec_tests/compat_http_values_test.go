//go:build minirehs_regions

package secvec_tests

import (
	"bytes"
	"math"
	"math/rand"

	"testing"

	"github.com/yaklang/secvec"
)

func TestHTTPValueModel(t *testing.T) {
	m, e := secvec.DefaultHTTPValueModel()
	if e != nil || m.Inputs().Width != len(secvec.HTTPValueVector{}) || secvec.DimValueCommonCategories+1 != len(secvec.HTTPValueVector{}) {
		t.Fatal("wrong schema", e)
	}
	var structure, delta bool
	for _, feature := range m.Inputs().Used {
		structure = structure || feature >= 96 && feature < 128
		delta = delta || feature >= 128 && feature < 160
	}
	if !structure || !delta {
		t.Fatal("trained model has unused feature blocks")
	}
	bad := bytes.Clone(httpForestAsset(t, "value"))
	bad[60] ^= 1
	for _, blob := range [][]byte{nil, bad, httpParamAsset(t), httpForestAsset(t, "rank"), httpForestAsset(t, "multi")} {
		if _, err := secvec.DecodeHTTPValueModel(blob); err == nil {
			t.Fatal("accepted mismatched schema or corrupt model")
		}
	}
	if _, e := secvec.DecodeHTTPMultiModel(httpForestAsset(t, "value")); e == nil {
		t.Fatal("request schema accepted value forest")
	}
	if m.Predict(nil) != (secvec.HTTPParamPrediction{}) {
		t.Fatal("nil value accepted")
	}
}

func TestHTTPFilterTreeBounds(t *testing.T) {
	f, err := secvec.DefaultHTTPFilter()
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewSource(70))
	var checked, skipped int
	stages := f.Thresholds()
	for _, c := range []*secvec.HTTPThresholdPlan{stages.Request, stages.Weak, stages.Decision.Single(), stages.High} {
		layout := c.Layout()
		x := make([]float32, layout.Forest.Width)
		for n := 0; n < 256; n++ {
			if n != 0 {
				for i := range x {
					x[i] = rng.Float32()*2 - 1
				}
			}
			margin := c.Margin(x)
			a, b, k, _ := readThreshold(t, c.Prefix(x, false))
			if a != (margin >= layout.Low) || b != (margin >= layout.High) || k > len(layout.Forest.Trees) {
				t.Fatalf("cut disagreement at %g", margin)
			}
			checked += k
			skipped += len(layout.Forest.Trees) - k
			if n < 4 {
				for _, cut := range []float64{margin, math.Nextafter(margin, math.Inf(-1)), math.Nextafter(margin, math.Inf(1))} {
					if hit, ok := c.At(x, cut); !ok || hit != (margin >= cut) {
						t.Fatal("adjacent threshold rounding")
					}
				}
			}
		}
	}
	if checked == 0 || skipped == 0 {
		t.Fatal("short circuit not exercised")
	}
	// Catastrophic cancellation at a block boundary must still follow
	// forward float64 addition and >= on ties.
	forest := secvec.RankForestSpec{Width: 1, Bias: 1e6}
	for _, leaf := range []float64{0, 0, 0, 0, 0, 0, 0, 0, 1e-12, -1e6} {
		forest.Trees = append(forest.Trees, []secvec.RankNode{{Feature: secvec.RankLeaf, Value: leaf}})
	}
	for _, v := range []float64{0, math.SmallestNonzeroFloat64, 1e-12} {
		c := compileForest(t, forest).Thresholds(v, v, false)
		if got, _, _, _ := readThreshold(t, c.Prefix(nil, false)); got != (c.Margin(nil) >= v) {
			t.Fatal("unsafe cancellation")
		}
	}
}
