package secvec

import (
	"fmt"
	"math"
	"strings"
	"testing"
)

func TestPredictionNumberFormat(t *testing.T) {
	for _, v := range []float32{0, math.Float32frombits(1 << 31), .005, .125, .375, .14999999, .15, .875, .9995, 1, -1, math.MaxFloat32, float32(math.NaN()), float32(math.Inf(1))} {
		var b strings.Builder
		writePredictionNumber(&b, v, 2)
		b.WriteByte('/')
		writePredictionNumber(&b, v*100, 1)
		if want := fmt.Sprintf("%.2f/%.1f", v, v*100); b.String() != want {
			t.Fatalf("value %x got %q want %q", math.Float32bits(v), b.String(), want)
		}
	}
}
