package secvec_tests

import (
	"reflect"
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
