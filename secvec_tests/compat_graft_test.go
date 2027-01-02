package secvec_tests

import (
	"math"
	"testing"

	"github.com/yaklang/secvec"
)

func TestVerdictTailBounds(t *testing.T) {
	// Separate opposing caps and supply extreme finite logits. Near-zero
	// temperatures exercise clipping. Wider ones exercise the exact fallback.
	for _, perClass := range []int{32, 80} {
		m := capacityModel(t, perClass)
		cfg := secvec.LexicalConfig{Damping: true}
		if p, ok := m.LexicalHead(); ok {
			cfg.Projector = p
		}
		m = lexicalSnapshot(t, m, cfg)
		n := len(m.Classes)
		m.TreeV3.ClassBias = make([]float32, n)
		for c := range m.Classes {
			if c > 1 {
				m.TreeV3.ClassBias[c] = -48
			}
			for j := range m.Classes[c].Prototypes {
				u := make([]float32, 128)
				u[0] = 1
				if c > 1 {
					u[0] = -1
				}
				u[1] = .0003 * float32(j%5)
				m.Classes[c].Prototypes[j].UnitCenter = u
			}
		}
		for _, temp := range []float32{.015, .08, .9} {
			m.ProtoTemp = temp
			m = m.Clone()
			for i := 0; i < 8; i++ {
				var v secvec.PVec2x
				v[0] = 1
				v[1] = float32(i) * .05
				v[60] = float32(i) * .15
				v[64] = float32(i%2) * .2
				fast := m.PredictSample(&secvec.Sample{VecSlice: v[:], RawPayload: []byte("inventory")}, false, false)
				exact := m.PredictSample(&secvec.Sample{VecSlice: v[:], RawPayload: []byte("inventory")}, true, false)
				if fast.Label != exact.Label || fast.Tier != exact.Tier || fast.IsOOD != exact.IsOOD || math.Abs(float64(fast.Confidence-exact.Confidence)) >= 1e-5 || math.Abs(float64(fast.AttackProb-exact.AttackProb)) >= 1e-5 || math.Abs(float64(fast.ProtoSimilarity-exact.ProtoSimilarity)) >= 1e-5 {
					t.Fatalf("perClass=%d temperature=%g query=%d disagrees with full inference", perClass, temp, i)
				}
			}
		}
	}
}
