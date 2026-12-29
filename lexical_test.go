package secvec

import (
	"encoding/json"
	"math"
	"runtime"
	"strings"
	"testing"

	"github.com/yaklang/secvec/vecplan"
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
	var f vecplan.LexicalKeys
	for _, n := range []int{0, 1, 2, 3, 95, 96, 97, 98, 99, 192, 8193} {
		b := []byte(strings.Repeat("z", n))
		f.Collect(b)
		if f.Count > len(f.Index) || (f.Count == 0) != (n < 3) {
			t.Fatalf("invalid feature count for %d bytes", n)
		}
	}
}

func TestLexicalKeyOrder(t *testing.T) {
	var buf [4099]byte
	for i := range buf {
		buf[i] = byte(43*i + i/17)
	}
	for size := 0; size <= len(buf); size++ {
		raw := buf[:size:size]
		var got, want vecplan.LexicalKeys
		got.Collect(raw)
		// Reference sampling and signed hashes, including both short tails.
		for i := 0; i <= len(raw)-3 && want.Count < len(want.Index); {
			gram := uint64(1)
			for j, c := range raw[i:min(i+5, len(raw))] {
				if c == '\r' || c == '\n' || c == '\t' {
					c = ' '
				}
				gram = gram<<8 | uint64(asciiLowerLUT[c])
				if j >= 2 {
					for _, salt := range [...]uint64{0x9e3779b97f4a7c15, 0xd6e8feb86659fd93} {
						h := lexicalHash(gram + salt)
						want.Index[want.Count] = uint16(h&16383 | (h>>63)<<15)
						want.Count++
					}
				}
			}
			switch {
			case len(raw) < 99:
				i++
			case i < 64:
				i += 2
			default:
				i += 1 + (len(raw)-67)/64
			}
		}
		if got != want {
			t.Fatalf("feature sequence changed at length %d", size)
		}
	}
}

func TestLexicalSparseProjection(t *testing.T) {
	raw := []byte(strings.Repeat("A\tB\r\nabc\x00\xff   a", 40))
	for _, width := range []int{8, 16, 29, 64} {
		q := &quantizedLexical{classes: width, scale: .0013, weights: make([]int8, lexicalBuckets*width)}
		for i := 0; i < len(q.weights); i += 11 {
			q.weights[i] = int8(17*i + i/13)
		}
		q.indexRows()
		if (q.sparse != nil) != (width >= 16) {
			t.Fatalf("unexpected index at width %d", width)
		}
		m := Model{lexical: q}
		for _, n := range []int{0, width - 1, width, 64} {
			for _, size := range []int{1, 2, 3, 4, 5, 31, 98, 99, len(raw)} {
				var got, want [64]float32
				m.projectLexical(raw[:size], &got, n)
				q.ProjectResidualLogits(raw[:size], want[:n])
				for c := range want {
					if math.Float32bits(want[c]) != math.Float32bits(got[c]) {
						t.Fatalf("width=%d n=%d size=%d class=%d got=%g want=%g", width, n, size, c, got[c], want[c])
					}
				}
			}
		}
	}
}

func TestLexicalEmptyRowsPreserveNormalization(t *testing.T) {
	const width = 29
	q := quantizedLexical{classes: width, weights: make([]int8, lexicalBuckets*width)}
	raw := []byte(strings.Repeat("ABCd %%12, 	xyz 1234-5678", 24))
	for _, empty := range []int{lexicalBuckets/4 - 1, lexicalBuckets / 4, lexicalBuckets * 3 / 4, lexicalBuckets} {
		clear(q.weights)
		for row := empty; row < lexicalBuckets; row++ {
			q.weights[row*width+row%width] = int8(row%127 + 1)
			q.weights[row*width+(row+1)%width] = -128
		}
		for _, scale := range []float32{math.SmallestNonzeroFloat32, 0.0013, math.MaxFloat32 / 4096} {
			q.scale = scale
			q.indexRows()
			if q.sparse == nil || (q.sparse.used != nil) != (empty >= lexicalBuckets/4) {
				t.Fatalf("unexpected index for %d empty buckets", empty)
			}
			for _, n := range []int{3, 4, 5, 6, 17, 97, 98, 99, 130, 131, 132, 191, 196, 258, 259, len(raw)} {
				var got, want [64]float32
				var keys vecplan.LexicalKeys
				keys.Collect(raw[:n])
				q.sparse.project(&keys, scale, &got)
				q.ProjectResidualLogits(raw[:n], want[:])
				for j := range want {
					if math.Float32bits(got[j]) != math.Float32bits(want[j]) {
						t.Fatalf("empty=%d scale=%g n=%d class=%d got=%x want=%x", empty, scale, n, j, math.Float32bits(got[j]), math.Float32bits(want[j]))
					}
				}
			}
		}
	}
}

func TestLexicalRowPacking(t *testing.T) {
	// Mix empty buckets, every inline length, and tails whose offsets
	// need more than sixteen bits. Include the last class and both
	// extremes of the signed weight range.
	const width = 64
	q := quantizedLexical{classes: width, scale: .0013, weights: make([]int8, lexicalBuckets*width)}
	raw := []byte(strings.Repeat("abcxyzABC+\x00\xff_ab12345\r\n", 24))
	var f vecplan.LexicalKeys
	f.Collect(raw)
	for i := 0; i < lexicalBuckets; i++ {
		for j := 0; j < i%16; j++ {
			q.weights[i*width+63-j] = int8(127 + j)
		}
	}
	// A full row in a repeated feature must still contribute in the
	// original order each time it is visited.
	start := int(f.Index[0]&(lexicalBuckets-1)) * width
	for j := 0; j < width; j++ {
		q.weights[start+j] = int8(-128 + j)
	}
	q.indexRows()
	if q.sparse == nil || len(q.sparse.tail) <= 1<<16 {
		t.Fatal("expected a large sparse index")
	}
	for i := 0; i < 32; i++ {
		var got, want [64]float32
		var keys vecplan.LexicalKeys
		keys.Collect(raw[i:])
		q.sparse.project(&keys, q.scale, &got)
		q.ProjectResidualLogits(raw[i:], want[:])
		for j := range got {
			if math.Float32bits(got[j]) != math.Float32bits(want[j]) {
				t.Fatalf("start=%d class=%d got %g want %g", i, j, got[j], want[j])
			}
		}
	}
}

type singleResidual struct{ v float32 }

func (r singleResidual) ProjectResidualLogits(_ []byte, out []float32) { out[0] += r.v }

func TestPositiveAttackResidualDamping(t *testing.T) {
	m := Model{dampLexical: true, Classes: []ClassEntry{{Meta: ClassMeta{IsAttack: true}, TrainedMLP: true}, {TrainedMLP: true}}}
	eval := func(d int, supp, delta float32) float64 {
		m.lexical = singleResidual{delta}
		var raw PVec4x
		raw[Dim2xSuppressSourceCode] = supp
		p := [2]float64{0.5, 0.5}
		var projection [64]float32
		m.projectLexical([]byte("text"), &projection, 2)
		m.fuseLogits(raw[:d], &projection, 0.5, []float64{0.5, 0.5}, p[:], 2)
		return p[0]
	}
	if eval(128, 0, 1) <= eval(128, 0.8, 1) || eval(128, 1, 1) != 0.5 || eval(64, 0, 1) <= 0.5 || eval(64, 0, 1) >= eval(128, 0, 1) || eval(64, 0, -1) >= 0.5 {
		t.Fatal("damping did not preserve signed residual semantics")
	}
	m.dampLexical = false
	if eval(64, 0, 1) <= 0.5 {
		t.Fatal("legacy v3 residual changed")
	}
}

func TestDowngradeCalibrationExtension(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	m.logitFusion, m.dampLexical = true, true
	m.prefixTemp = 1.25
	m.prefixBias = make([]float32, m.DeepV3.OutClasses)
	m.prefixBias[0] = 0.1875
	for _, legacy := range []bool{false, true} {
		m.dampLexical = !legacy
		b, err := m.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		restored, err := DecodeModel(b)
		if err != nil {
			t.Fatal(err)
		}
		p, err := restored.Downgrade(64)
		if err != nil {
			t.Fatal(err)
		}
		if p.MLPTemp != 1.25 || p.TreeV3.ClassBias[0] != 0.1875 || p.dampLexical != !legacy {
			t.Fatal("prefix calibration did not round trip")
		}
	}
}

func TestLexicalVerdictCalibrationAndBatches(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	n := m.DeepV3.OutClasses
	q := &quantizedLexical{classes: n, scale: 0.0063, weights: make([]int8, lexicalBuckets*n)}
	rng := splitMix64{state: 91}
	for i := range q.weights {
		q.weights[i] = int8(int(rng.float64()*255) - 127)
	}
	m.lexical, m.logitFusion, m.dampLexical = q, true, true
	m.vectorCal = &neuralCalibration{Temp: 1.7, Bias: make([]float32, n)}
	m.prefixVectorCal = &neuralCalibration{Temp: 2.1, Bias: make([]float32, n)}
	m.vectorCal.Bias[0], m.prefixVectorCal.Bias[1] = 2, 3
	binary, err := m.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	m, err = DecodeModel(binary)
	if err != nil {
		t.Fatal(err)
	}
	for _, dim := range []int{64, 128} {
		view, err := m.Downgrade(dim)
		if err != nil {
			t.Fatal(err)
		}
		if view.vectorCal == nil || (dim == 64 && view.vectorCal.Temp != 2.1) {
			t.Fatal("lost vector calibration")
		}
		v := EmbedPayload2xString("inventory")
		// Identical vectors, different bytes and an empty slot exercise the
		// vector/lexical calibration choice and vector-only verdict cache.
		raws := [][]byte{nil, []byte("ab"), []byte("Quarter\tOne"), []byte("QUARTER\rONE"), []byte(strings.Repeat("item\xff", 423))}
		params := make([]ParamSlot, len(raws))
		want := make([]Prediction, len(raws))
		for i, raw := range raws {
			params[i] = ParamSlot{Value: string(raw), Vec2x: v}
			want[i] = view.predictWithPayload(v[:], raw, false, false)
			fast := view.predictWithPayload(v[:], raw, false, true)
			rich := view.predictWithPayload(v[:], raw, true, true)
			for _, got := range []Prediction{fast, rich} {
				if got.Label != want[i].Label || math.Abs(float64(got.Confidence-want[i].Confidence)) >= 1e-5 {
					t.Fatalf("dim %d slot %d backend mismatch", dim, i)
				}
			}
			if view.cFast != nil && len(raw) > 0 {
				var residual [64]float32
				q.ProjectResidualLogits(raw, residual[:n])
				var prim, codeSupp float32
				for k, x := range v[:dim] {
					if k == 60 || k == 62 || k >= 77 && k <= 79 {
						codeSupp = max(codeSupp, x)
					}
					if k >= 24 && k <= 39 || k == 61 || k >= 64 && k <= 75 || k >= 82 && k <= 87 {
						prim = max(prim, x)
					}
				}
				gain := 1 - min(float32(1), max(float32(0), (codeSupp-0.45)/0.40))
				if dim == 64 {
					if prim < 0.35 {
						gain *= 0.08
					} else {
						gain *= 0.18
					}
				}
				var peak float32
				for c, cl := range view.Classes {
					if cl.Meta.IsAttack && cl.TrainedMLP {
						peak = max(peak, residual[c]*gain)
					}
				}
				var saved [64]float32
				verdict, _ := view.cFast.runCFusedFastVerdict(v[:], dim, raw, &saved)
				got := verdict.lexicalAttack
				if math.Abs(float64(peak-got)) >= 1e-5 {
					t.Fatalf("dim %d slot %d residual delta %g", dim, i, peak-got)
				}
			}
		}
		if want[0].Confidence == want[1].Confidence {
			t.Fatal("vector calibration did not change the posterior")
		}
		w := NewChain(PolicyRunAll, &ModelStage{Model: view}).screenHTTPParams(params)
		for i, got := range w.out {
			if got.Label != want[i].Label || math.Abs(float64(got.Confidence-want[i].Confidence)) >= 1e-5 {
				t.Fatalf("dim %d batch slot %d mismatch", dim, i)
			}
		}
		w.release()
	}
}

func BenchmarkLexicalInference(b *testing.B) {
	m, err := DefaultPayloadModel()
	if err != nil {
		b.Fatal(err)
	}
	q := &quantizedLexical{classes: len(m.Classes), scale: 0.003, weights: make([]int8, lexicalBuckets*len(m.Classes))}
	for i := range q.weights {
		q.weights[i] = int8(i%127 - 63)
	}
	m.lexical, m.logitFusion = q, true
	m.refreshProtoNormCache()
	texts := []string{"inventory detail", "regional price list", "quarterly summary", "application settings"}
	params := make([]ParamSlot, len(texts))
	bytes := make([][]byte, len(texts))
	for i, v := range texts {
		bytes[i] = []byte(v)
		params[i] = ParamSlot{Value: v, Vec2x: EmbedPayload2x(bytes[i])}
	}
	c := NewChain(PolicyRunAll, &ModelStage{Model: m})
	b.Run("SinglePayload", func(b *testing.B) {
		for _, raw := range bytes {
			m.PredictPayloadFast2x(raw)
		}
		b.ReportAllocs()
		b.ResetTimer()
		calls := runtime.NumCgoCall()
		for i := 0; i < b.N; i++ {
			m.PredictPayloadFast2x(bytes[i%len(bytes)])
		}
		b.ReportMetric(float64(runtime.NumCgoCall()-calls)/float64(b.N), "cgo/op")
	})
	b.Run("HTTP4", func(b *testing.B) {
		c.screenHTTPParams(params).release()
		b.ReportAllocs()
		b.ResetTimer()
		calls := runtime.NumCgoCall()
		for i := 0; i < b.N; i++ {
			c.screenHTTPParams(params).release()
		}
		b.ReportMetric(float64(runtime.NumCgoCall()-calls)/float64(b.N), "cgo/op")
		b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(4*b.N), "ns/param")
	})
}

// Independent reference mixing for the key order test.
func lexicalHash(x uint64) uint64 {
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}
