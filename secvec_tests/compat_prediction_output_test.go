package secvec_tests

import (
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

func TestExplanationResultOwnership(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	var v secvec.PVec2x
	for i := range v {
		v[i] = .8
	}
	a, b := m.Predict2x(v), m.Predict2x(v)
	if len(a.TopK) == 0 || len(a.TopDrivers) == 0 || len(a.TopK) != cap(a.TopK) || len(a.TopDrivers) != cap(a.TopDrivers) {
		t.Fatal("unexpected output sizes")
	}
	if !reflect.DeepEqual(a, b) {
		t.Fatal("unstable predictions")
	}
	a.TopK[0].Label = "changed"
	a.TopDrivers[0].Name = "changed"
	if !reflect.DeepEqual(b, m.Predict2x(v)) {
		t.Fatal("mutable predictions alias another call")
	}
}

func TestPredictionNumberFormat(t *testing.T) {
	for _, v := range []float32{0, math.Float32frombits(1 << 31), .005, .125, .375, .14999999, .15, .875, .9995, 1, -1, math.MaxFloat32, float32(math.NaN()), float32(math.Inf(1))} {
		var b strings.Builder
		secvec.WritePredictionNumber(&b, v, 2)
		b.WriteByte('/')
		secvec.WritePredictionNumber(&b, v*100, 1)
		if want := fmt.Sprintf("%.2f/%.1f", v, v*100); b.String() != want {
			t.Fatalf("value %x got %q want %q", math.Float32bits(v), b.String(), want)
		}
	}
}
