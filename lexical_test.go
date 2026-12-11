package secvec

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

func TestLexicalModelRoundTrip(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	ids := make(map[string]int)
	for i, c := range m.Classes {
		ids[c.Meta.Name] = i
	}
	// Deliberately ambiguous vectors ensure that the raw-byte head learns a signal.
	var train []Sample
	for i := 0; i < 32; i++ {
		train = append(train, Sample{Label: ClassBenignAlphaIdent, RawPayload: []byte("inventory detail")},
			Sample{Label: ClassSQLi, RawPayload: []byte("batch record test")})
	}
	q, err := fitLexicalResidual(m, train, ids)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("batch record test")
	var projection [64]float32
	q.ProjectResidualLogits(raw, projection[:len(ids)])
	if projection[ids[ClassSQLi]] <= 0 {
		t.Fatal("expected positive residual for training class")
	}
	m.lexical, m.logitFusion = q, true
	m.refreshProtoNormCache()
	data, err := m.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := DecodeModel(data)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []int{64, 128} {
		model, err := restored.Downgrade(d)
		if err != nil {
			t.Fatal(err)
		}
		if model.lexical == nil || !model.logitFusion {
			t.Fatal("lost model extension")
		}
		vec := EmbedPayload2x(raw)
		for _, payload := range [][]byte{nil, raw} {
			fast := model.predictWithPayload(vec[:], payload, false, true)
			ref := model.predictWithPayload(vec[:], payload, false, false)
			if fast.Label != ref.Label || math.Abs(float64(fast.AttackProb-ref.AttackProb)) >= 1e-4 {
				t.Fatal("logit fusion backend drift")
			}
		}
	}
	jsonBytes, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	fromJSON, err := DecodeModel(jsonBytes)
	if err != nil {
		t.Fatal(err)
	}
	jp := fromJSON.PredictPayloadFast2x(raw)
	bp := restored.PredictPayloadFast2x(raw)
	if jp.Label != bp.Label || jp.Confidence != bp.Confidence {
		t.Fatal("JSON round trip lost residual")
	}
	if testing.AllocsPerRun(32, func() { q.ProjectResidualLogits(raw, projection[:len(ids)]) }) != 0 {
		t.Fatal("lexical projection allocated")
	}
	params := []ParamSlot{{Value: string(raw), Vec2x: EmbedPayload2x(raw)}, {Value: "inventory detail", Vec2x: EmbedPayload2xString("inventory detail")}}
	for _, policy := range []ChainPolicy{PolicyCascade, PolicyRunAll, PolicyStopOnAttack} {
		chain := NewChain(policy, FastScalarGate{}, &ModelStage{Model: restored})
		w := chain.screenHTTPParams(params)
		for i, p := range params {
			ref := chain.runSliceFast(p.Vec2x[:], []byte(p.Value))
			if w.out[i].Label != ref.Label || w.out[i].Confidence != ref.Confidence {
				t.Fatalf("batched HTTP differs at %d", i)
			}
		}
		w.release()
	}
	got, want := restored.PredictPayloadFast2x(raw), m.PredictPayloadFast2x(raw)
	if got.Label != want.Label || got.Confidence != want.Confidence {
		t.Fatal("serialization changed prediction")
	}
}

func TestLexicalFeatureBudget(t *testing.T) {
	var f lexicalFeatures
	for _, n := range []int{0, 1, 2, 3, 95, 96, 97, 98, 99, 192, 8193} {
		b := []byte(strings.Repeat("z", n))
		f.collect(b)
		if f.n > len(f.index) || (f.n == 0) != (n < 3) {
			t.Fatalf("invalid feature count for %d bytes", n)
		}
	}
}
