package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
)

// Keep the deterministic sequence of the original parity fixture separate
// from implementation-specific training state.
type fixtureSplitMix struct{ state uint64 }

func (r *fixtureSplitMix) uint64() uint64 {
	r.state += 0x9e3779b97f4a7c15
	x := r.state
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}
func (r *fixtureSplitMix) float64() float64 { return float64(r.uint64()>>11) * (1.0 / (1 << 53)) }

func TestPredictionBackendIsolation(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	var v secvec.PVec2x
	v[1] = .25
	before := m.InferenceKernels()
	a := m.PredictFastSlice(v[:])
	_ = m.PredictPortable(v[:], false)
	_ = m.PredictPortable(v[:], true)
	b := m.PredictFastSlice(v[:])
	if before != m.InferenceKernels() || a.Label != b.Label || a.Confidence != b.Confidence {
		t.Fatal("portable projection changed serving model")
	}
}

func TestFieldScreenBatch(t *testing.T) {
	chain := secvec.NewChain(secvec.PolicyRunAll, secvec.FastScalarGate{})
	for _, n := range []int{64, 65, 130, 2, 129, 3, 130} {
		fields := make([]secvec.ParamSlot, n)
		for j := range fields {
			fields[j] = secvec.ParamSlot{Name: "user-agent", Location: secvec.LocHeader, Value: "client"}
			if j%3 == 0 {
				fields[j].Location = secvec.LocQuery
			}
			if j%5 == 0 {
				fields[j].Value = "client%"
			}
		}
		for round := 0; round < 2; round++ {
			count := 0
			if !chain.ScreenHTTPFields(fields, func(i int, admitted bool, v secvec.Prediction) {
				if i != count || admitted != (round == 1 || i%3 == 0 || i%5 == 0) {
					t.Fatalf("admission n=%d round=%d i=%d", n, round, i)
				}
				if admitted && v.Label != chain.RunFieldFast(&fields[i]).Label {
					t.Fatal("admitted batch label")
				}
				count++
			}) || count != n {
				t.Fatalf("batch count %d want %d", count, n)
			}
			for i := range fields {
				fields[i].Location = secvec.LocQuery
			}
		}
	}
	if chain.ScreenHTTPFields([]secvec.ParamSlot{{}}, nil) {
		t.Fatal("unexpected one-element batch")
	}
}

func residualTable(t testing.TB, n int, scale float32, weights []int8) *secvec.LexicalProjector {
	t.Helper()
	p, err := secvec.CompileLexicalProjector(n, scale, weights)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func lexicalSnapshot(t testing.TB, m *secvec.Model, c secvec.LexicalConfig) *secvec.Model {
	t.Helper()
	view, err := m.WithLexical(c)
	if err != nil {
		t.Fatal(err)
	}
	return view
}

func projectBatch(t testing.TB, c *secvec.Chain, p []secvec.ParamSlot) []secvec.Prediction {
	t.Helper()
	result := make([]secvec.Prediction, len(p))
	n := 0
	if !c.ScreenHTTPFields(p, func(i int, admitted bool, pred secvec.Prediction) {
		if !admitted || i != n {
			t.Fatalf("batch field %d, expected %d", i, n)
		}
		result[i] = pred
		n++
	}) || n != len(p) {
		t.Fatalf("missing batch projections %d of %d", n, len(p))
	}
	return result
}

func TestIndependentLexicalCalibration(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	original := m.LexicalState()
	cfg := secvec.LexicalConfig{Damping: true, PrefixTemperature: 1.25, PrefixBias: make([]float32, m.DeepV3.OutClasses)}
	cfg.PrefixBias[0] = .1875
	cp := lexicalSnapshot(t, m, cfg)
	cfg.PrefixBias[0] = 9
	p, err := cp.Downgrade(64)
	if err != nil || p.TreeV3.ClassBias[0] != .1875 || m.LexicalState() != original {
		t.Fatal("calibration aliases source")
	}
	if _, err := m.WithLexical(secvec.LexicalConfig{VectorTemperature: 1}); err == nil {
		t.Fatal("incomplete calibration accepted")
	}
	var rows [2]secvec.PVec2x
	var out [2]secvec.Prediction
	out[0].Label = "unchanged"
	for _, ends := range [][]uintptr{{1}, {2, 1}, {1, 3}} {
		if cp.PredictNativeBatchInto(rows[:], out[:], []byte("ab"), ends) || out[0].Label != "unchanged" {
			t.Fatal("invalid projected batch accepted")
		}
	}
}
