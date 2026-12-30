//go:build minirehs_regions

package secvec_tests

import (
	"github.com/yaklang/secvec"
	"math"
	"testing"
)

func readThreshold(t testing.TB, r secvec.HTTPThresholdResult) (bool, bool, int, float64) {
	t.Helper()
	if !r.Available {
		t.Fatal("missing threshold observation")
	}
	return r.Hit, r.High, r.Trees, r.Sum
}

func TestThresholdInspectionLifetime(t *testing.T) {
	f, err := secvec.DefaultHTTPFilter()
	if err != nil {
		t.Fatal(err)
	}
	c := f.Thresholds().Request
	v := make([]float32, len(secvec.HTTPMultiVector{}))
	x := c.Layout()
	raw := c.Prefix(v, false)
	x.LowBounds[0].Upper++
	x.Forest.Trees[0][0].Value++
	if len(x.Guards) > 0 {
		x.Guards[0].Cut++
	}
	for i := range x.Steps {
		if len(x.Steps[i].Dimensions) > 0 {
			x.Steps[i].Dimensions[0]++
		}
	}
	if r := c.Prefix(v, false); r != raw || !raw.Available || c.Layout().LowBounds[0] == x.LowBounds[0] {
		t.Fatal("mutable inspection")
	}
	if r := c.Prefix(v[:1], false); r.Available || !math.IsNaN(c.Resume(v, r)) {
		t.Fatal("partial input accepted")
	}
	raw.Trees = 1
	if !math.IsNaN(c.Resume(v, raw)) {
		t.Fatal("unaligned prefix")
	}
}
