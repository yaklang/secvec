package secvec

import (
	"math"
	"reflect"
	"testing"
)

func TestGraftRetainsVectorPredictions(t *testing.T) {
	base, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	// Exercise the arithmetic-fusion release contract even if the bundled
	// artifact is replaced by a graft in the future.
	base.logitFusion, base.dampLexical = false, false
	base.lexical, base.vectorCal, base.prefixVectorCal = nil, nil, nil
	base.prefixTemp, base.prefixBias = 0, nil
	base.refreshProtoNormCache()
	training := []Sample{{Label: ClassBenignAlphaIdent, RawPayload: []byte("inventory date")}, {Label: ClassSQLi, RawPayload: []byte("record example")}}
	m, err := GraftLexical(base, training)
	if err != nil {
		t.Fatal(err)
	}
	// Move both raw heads away from the originals so accidentally selecting
	// one cannot pass as a consequence of equal calibration parameters.
	m.MLPTemp = 2
	m.TreeV3.ClassBias = make([]float32, len(m.Classes))
	m.TreeV3.ClassBias[0] = 3
	m.prefixTemp = 2.5
	m.prefixBias = append([]float32(nil), m.TreeV3.ClassBias...)
	cloned := m.Clone()
	cloned.vectorCal.Temp++
	cloned.vectorCal.Bias[0]++
	cloned.prefixVectorCal.Temp++
	cloned.prefixVectorCal.Bias[0]++
	if m.vectorCal.Temp == cloned.vectorCal.Temp || m.vectorCal.Bias[0] == cloned.vectorCal.Bias[0] ||
		m.prefixVectorCal.Temp == cloned.prefixVectorCal.Temp || m.prefixVectorCal.Bias[0] == cloned.prefixVectorCal.Bias[0] {
		t.Fatal("clone shares calibration")
	}
	data, err := m.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	m, err = DecodeModel(data)
	if err != nil {
		t.Fatal(err)
	}
	rng := splitMix64{state: 52601}
	vecs := []PVec2x{{}, EmbedPayload2xString("inventory date"), EmbedPayload2xString("regional calendar")}
	for i := 0; i < 48; i++ {
		var v PVec2x
		for d := range v {
			if i%2 != 0 || d%5 == 0 {
				v[d] = float32(rng.float64()*2 - 1)
			}
		}
		vecs = append(vecs, v)
	}
	for _, d := range []int{64, 128} {
		ref, err := base.Downgrade(d)
		if err != nil {
			t.Fatal(err)
		}
		graft, err := m.Downgrade(d)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(ref.PredictFast2xBatch(vecs, nil), graft.PredictFast2xBatch(vecs, nil)) {
			t.Fatalf("%dd batch drift", d)
		}
		for i, v := range vecs {
			if !reflect.DeepEqual(ref.Predict2x(v), graft.Predict2x(v)) || !reflect.DeepEqual(ref.PredictFast2x(v), graft.PredictFast2x(v)) ||
				!reflect.DeepEqual(ref.predictSliceCoreMode(v[:], false, false), graft.predictSliceCoreMode(v[:], false, false)) {
				t.Fatalf("%dd vector %d drift", d, i)
			}
		}
	}
}

func TestLexicalFusedGradient(t *testing.T) {
	row := lexicalFitRow{features: []signedBucket{{0, -2}}, logBase: []float64{math.Log(.45), math.Log(.55)}, label: 0, weight: 3.25, gate: .73, gain: .17, norm: .5}
	w := []float64{-.8, .6}
	attack, trained := []bool{true, false}, []bool{true, true}
	grad, h := make([]float64, 2), make([]float64, 2)
	rows := []lexicalFitRow{row}
	loss := func() float64 {
		v := lexicalObjective(rows, w, attack, trained, nil, nil)
		n := math.Hypot(w[0], w[1])
		return v - .5*lexicalRidge*n*n - lexicalGroup*n - lexicalL1*(math.Abs(w[0])+math.Abs(w[1]))
	}
	lexicalObjective(rows, w, attack, trained, grad, h)
	for i := range w {
		const step = 1e-4
		center := loss()
		w[i] += step
		plus := loss()
		w[i] -= 2 * step
		minus := loss()
		w[i] += step
		if math.Abs((plus-minus)/(2*step)+grad[i]) > 1e-7 || math.Abs((plus+minus-2*center)/(step*step)-h[i]) > 1e-6 {
			t.Fatalf("coordinate %d differs from finite differences", i)
		}
	}
}
