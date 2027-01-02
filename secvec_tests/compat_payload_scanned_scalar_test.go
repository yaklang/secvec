package secvec_tests

import (
	"math"
	"testing"

	"github.com/yaklang/secvec/projector"
)

func TestScalarClampMatchesFeatureBits(t *testing.T) {
	check := func(x float64) {
		got, want := math.Float32bits(projector.Ratio(x)), math.Float32bits(projector.Clamp(x))
		if got != want {
			t.Fatalf("scalar clamp(%g) = %08x, want %08x", x, got, want)
		}
	}
	check(math.Copysign(0, -1))
	check(-math.SmallestNonzeroFloat64)
	check(math.Nextafter(1, 0))
	check(math.Nextafter(1, 2))
	// Include the scaled transition and case-flip rates that saturate at 1.
	for n := 1; n <= 64; n++ {
		for i := 0; i <= n; i++ {
			ratio := float64(i) / float64(n)
			check(ratio)
			check(ratio * 1.4)
			check(ratio * 1.6)
		}
	}
}
