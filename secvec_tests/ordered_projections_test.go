package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/ordered"
)

type sphereFixture struct {
	ordered.SphereSpace
	route *ordered.SpherePlan
}

func inverseFactor(t testing.TB, m *secvec.Model, mask, c, j int) float64 {
	t.Helper()
	f, ok := m.PrototypeInverseNorm(mask, c, j)
	if !ok {
		t.Fatalf("missing mask %d class %d index %d", mask, c, j)
	}
	return float64(f)
}

func TestOrderedProjectionBounds(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	v := []float64{43}
	if m.PredictPortableBatchInto(make([]secvec.PVec2x, 1), nil) {
		t.Fatal("short batch output accepted")
	}
	if _, ok := m.NativePrototypes(nil); ok {
		t.Fatal("short native input accepted")
	}
	for _, j := range []int{-1, int(^uint(0) >> 1)} {
		if _, ok := m.PrototypeInverseNorm(1, 0, j); ok {
			t.Fatal("invalid prototype index")
		}
	}
	m.DeepV3.SubCenters = int(^uint(0) >> 1)
	if _, ok := m.PortableLogitsInto(nil, v); ok || v[0] != 43 {
		t.Fatal("invalid model wrote a prefix")
	}
	s := syntheticSphereModel(64)
	if s.route.Score(make([]float32, 64), 1, 1, make([]float32, len(s.Offsets)-1), nil) {
		t.Fatal("short indices accepted")
	}
	s.Offsets[1] = s.Count + 1
	if s.Compile() != nil {
		t.Fatal("unordered offsets accepted")
	}
}
