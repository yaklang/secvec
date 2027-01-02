package secvec_tests

import (
	"encoding/json"
	"math"
	"runtime"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/vecplan"
)

func TestLexicalModelRoundTrip(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	ids := make(map[string]int)
	for i, c := range m.Classes {
		ids[c.Meta.Name] = i
	}
	// Deliberately ambiguous vectors ensure that the raw-byte head learns a signal.
	var train []secvec.Sample
	for i := 0; i < 32; i++ {
		train = append(train, secvec.Sample{Label: secvec.ClassBenignAlphaIdent, RawPayload: []byte("inventory detail")},
			secvec.Sample{Label: secvec.ClassSQLi, RawPayload: []byte("batch record test")})
	}
	q, err := secvec.FitLexicalProjector(m, train)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("batch record test")
	var projection [64]float32
	q.ProjectResidualLogits(raw, projection[:len(ids)])
	if projection[ids[secvec.ClassSQLi]] <= 0 {
		t.Fatal("expected positive residual for training class")
	}
	m = lexicalSnapshot(t, m, secvec.LexicalConfig{Projector: q, Damping: m.LexicalState().Damping})
	data, err := m.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := secvec.DecodeModel(data)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []int{64, 128} {
		model, err := restored.Downgrade(d)
		if err != nil {
			t.Fatal(err)
		}
		if !model.LexicalState().Active || !model.LexicalState().LogitFusion {
			t.Fatal("lost model extension")
		}
		vec := secvec.EmbedPayload2x(raw)
		for _, payload := range [][]byte{nil, raw} {
			fast := model.PredictSample(&secvec.Sample{VecSlice: vec[:], RawPayload: payload}, false, false)
			ref := model.PredictSample(&secvec.Sample{VecSlice: vec[:], RawPayload: payload}, false, true)
			if fast.Label != ref.Label || math.Abs(float64(fast.AttackProb-ref.AttackProb)) >= 1e-4 {
				t.Fatal("logit fusion backend drift")
			}
		}
	}
	jsonBytes, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	fromJSON, err := secvec.DecodeModel(jsonBytes)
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
	params := []secvec.ParamSlot{{Value: string(raw), Vec2x: secvec.EmbedPayload2x(raw)}, {Value: "inventory detail", Vec2x: secvec.EmbedPayload2xString("inventory detail")}}
	for _, policy := range []secvec.ChainPolicy{secvec.PolicyCascade, secvec.PolicyRunAll, secvec.PolicyStopOnAttack} {
		chain := secvec.NewChain(policy, secvec.FastScalarGate{}, &secvec.ModelStage{Model: restored})
		predictions := projectBatch(t, chain, params)
		for i, p := range params {
			ref := chain.RunFieldFast(&p)
			if predictions[i].Label != ref.Label || predictions[i].Confidence != ref.Confidence {
				t.Fatalf("batched HTTP differs at %d", i)
			}
		}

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
				gram = gram<<8 | uint64(referenceLowerByte(c))
				if j >= 2 {
					for _, salt := range [...]uint64{0x9e3779b97f4a7c15, 0xd6e8feb86659fd93} {
						h := referenceGramHash(gram + salt)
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
		weights := make([]int8, vecplan.LexicalBuckets*width)
		for i := 0; i < len(weights); i += 11 {
			weights[i] = int8(17*i + i/13)
		}
		p, err := secvec.CompileLexicalProjector(width, .0013, weights)
		if err != nil {
			t.Fatal(err)
		}
		layout := p.Layout()
		if layout.Sparse != (width >= 16) {
			t.Fatalf("unexpected index at width %d", width)
		}

		for _, n := range []int{0, width - 1, width, 64} {
			for _, size := range []int{1, 2, 3, 4, 5, 31, 98, 99, len(raw)} {

				got, want := compareLexicalRows(t, p, raw[:size], n)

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
	weights := make([]int8, vecplan.LexicalBuckets*width)
	raw := []byte(strings.Repeat("ABCd %%12, 	xyz 1234-5678", 24))
	for _, empty := range []int{vecplan.LexicalBuckets/4 - 1, vecplan.LexicalBuckets / 4, vecplan.LexicalBuckets * 3 / 4, vecplan.LexicalBuckets} {
		clear(weights)
		for row := empty; row < vecplan.LexicalBuckets; row++ {
			weights[row*width+row%width] = int8(row%127 + 1)
			weights[row*width+(row+1)%width] = -128
		}
		for _, scale := range []float32{math.SmallestNonzeroFloat32, 0.0013, math.MaxFloat32 / 4096} {

			p, err := secvec.CompileLexicalProjector(width, scale, weights)
			if err != nil {
				t.Fatal(err)
			}
			layout := p.Layout()
			if !layout.Sparse || layout.SkipsEmpty != (empty >= vecplan.LexicalBuckets/4) {
				t.Fatalf("unexpected index for %d empty buckets", empty)
			}
			for _, n := range []int{3, 4, 5, 6, 17, 97, 98, 99, 130, 131, 132, 191, 196, 258, 259, len(raw)} {

				got, want := compareLexicalRows(t, p, raw[:n], 64)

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
	weights := make([]int8, vecplan.LexicalBuckets*width)
	raw := []byte(strings.Repeat("abcxyzABC+\x00\xff_ab12345\r\n", 24))
	var f vecplan.LexicalKeys
	f.Collect(raw)
	for i := 0; i < vecplan.LexicalBuckets; i++ {
		for j := 0; j < i%16; j++ {
			weights[i*width+63-j] = int8(127 + j)
		}
	}
	// A full row in a repeated feature must still contribute in the
	// original order each time it is visited.
	start := int(f.Index[0]&(vecplan.LexicalBuckets-1)) * width
	for j := 0; j < width; j++ {
		weights[start+j] = int8(-128 + j)
	}
	p, err := secvec.CompileLexicalProjector(width, .0013, weights)
	if err != nil {
		t.Fatal(err)
	}
	layout := p.Layout()
	if !layout.Sparse || layout.TailEntries <= 1<<16 {
		t.Fatal("expected a large sparse index")
	}
	for i := 0; i < 32; i++ {

		got, want := compareLexicalRows(t, p, raw[i:], 64)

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
	damped := true
	m := secvec.Model{Classes: []secvec.ClassEntry{{Meta: secvec.ClassMeta{IsAttack: true}, TrainedMLP: true}, {TrainedMLP: true}}}
	eval := func(d int, supp, delta float32) float64 {
		head := singleResidual{delta}
		var raw secvec.PVec4x
		raw[secvec.Dim2xSuppressSourceCode] = supp
		p := [2]float64{0.5, 0.5}
		out, ok := m.FuseResidual(raw[:d], []byte("text"), .5, []float64{.5, .5}, p[:], head, damped)
		if !ok {
			t.Fatal("missing lexical fusion")
		}
		copy(p[:], out)
		return p[0]
	}
	if eval(128, 0, 1) <= eval(128, 0.8, 1) || eval(128, 1, 1) != 0.5 || eval(64, 0, 1) <= 0.5 || eval(64, 0, 1) >= eval(128, 0, 1) || eval(64, 0, -1) >= 0.5 {
		t.Fatal("damping did not preserve signed residual semantics")
	}
	damped = false
	if eval(64, 0, 1) <= 0.5 {
		t.Fatal("legacy v3 residual changed")
	}
}

func TestDowngradeCalibrationExtension(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	base := m
	for _, legacy := range []bool{false, true} {
		cfg := secvec.LexicalConfig{Damping: !legacy, PrefixTemperature: 1.25, PrefixBias: make([]float32, m.DeepV3.OutClasses)}
		cfg.PrefixBias[0] = .1875
		if head, ok := base.LexicalHead(); ok {
			cfg.Projector = head
		}
		m := lexicalSnapshot(t, base, cfg)
		b, err := m.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		restored, err := secvec.DecodeModel(b)
		if err != nil {
			t.Fatal(err)
		}
		p, err := restored.Downgrade(64)
		if err != nil {
			t.Fatal(err)
		}
		if p.MLPTemp != 1.25 || p.TreeV3.ClassBias[0] != 0.1875 || p.LexicalState().Damping != !legacy {
			t.Fatal("prefix calibration did not round trip")
		}
	}
}

func TestLexicalVerdictCalibrationAndBatches(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	n := m.DeepV3.OutClasses
	weights := make([]int8, vecplan.LexicalBuckets*n)
	rng := fixtureSplitMix{state: 91}
	for i := range weights {
		weights[i] = int8(int(rng.float64()*255) - 127)
	}
	q := residualTable(t, n, .0063, weights)
	cfg := secvec.LexicalConfig{Projector: q, Damping: true, VectorTemperature: 1.7, PrefixVectorTemperature: 2.1, VectorBias: make([]float32, n), PrefixVectorBias: make([]float32, n)}
	cfg.VectorBias[0], cfg.PrefixVectorBias[1] = 2, 3
	m = lexicalSnapshot(t, m, cfg)
	binary, err := m.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	m, err = secvec.DecodeModel(binary)
	if err != nil {
		t.Fatal(err)
	}
	for _, dim := range []int{64, 128} {
		view, err := m.Downgrade(dim)
		if err != nil {
			t.Fatal(err)
		}
		if !view.LexicalState().VectorCalibrated || (dim == 64 && view.LexicalState().VectorTemperature != 2.1) {
			t.Fatal("lost vector calibration")
		}
		v := secvec.EmbedPayload2xString("inventory")
		// Identical vectors, different bytes and an empty slot exercise the
		// vector/lexical calibration choice and vector-only verdict cache.
		raws := [][]byte{nil, []byte("ab"), []byte("Quarter\tOne"), []byte("QUARTER\rONE"), []byte(strings.Repeat("item\xff", 423))}
		params := make([]secvec.ParamSlot, len(raws))
		want := make([]secvec.Prediction, len(raws))
		for i, raw := range raws {
			params[i] = secvec.ParamSlot{Value: string(raw), Vec2x: v}
			want[i] = view.PredictSample(&secvec.Sample{VecSlice: v[:], RawPayload: raw}, false, true)
			fast := view.PredictSample(&secvec.Sample{VecSlice: v[:], RawPayload: raw}, false, false)
			rich := view.PredictSample(&secvec.Sample{VecSlice: v[:], RawPayload: raw}, true, false)
			for _, got := range []secvec.Prediction{fast, rich} {
				if got.Label != want[i].Label || math.Abs(float64(got.Confidence-want[i].Confidence)) >= 1e-5 {
					t.Fatalf("dim %d slot %d backend mismatch", dim, i)
				}
			}
			if view.InferenceKernels().Prepared && len(raw) > 0 {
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
				probe := view.NativeLexical(v[:], raw)
				if !probe.Available {
					t.Fatal("native observation unavailable")
				}
				got := probe.AttackResidual
				if math.Abs(float64(peak-got)) >= 1e-5 {
					t.Fatalf("dim %d slot %d residual delta %g", dim, i, peak-got)
				}
			}
		}
		if want[0].Confidence == want[1].Confidence {
			t.Fatal("vector calibration did not change the posterior")
		}
		predictions := projectBatch(t, secvec.NewChain(secvec.PolicyRunAll, &secvec.ModelStage{Model: view}), params)
		for i, got := range predictions {
			if got.Label != want[i].Label || math.Abs(float64(got.Confidence-want[i].Confidence)) >= 1e-5 {
				t.Fatalf("dim %d batch slot %d mismatch", dim, i)
			}
		}

	}
}

func BenchmarkLexicalInference(b *testing.B) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		b.Fatal(err)
	}
	n := len(m.Classes)
	weights := make([]int8, vecplan.LexicalBuckets*n)
	for i := range weights {
		weights[i] = int8(i%127 - 63)
	}
	q := residualTable(b, n, .003, weights)
	m = lexicalSnapshot(b, m, secvec.LexicalConfig{Projector: q, Damping: m.LexicalState().Damping})
	texts := []string{"inventory detail", "regional price list", "quarterly summary", "application settings"}
	params := make([]secvec.ParamSlot, len(texts))
	bytes := make([][]byte, len(texts))
	for i, v := range texts {
		bytes[i] = []byte(v)
		params[i] = secvec.ParamSlot{Value: v, Vec2x: secvec.EmbedPayload2x(bytes[i])}
	}
	c := secvec.NewChain(secvec.PolicyRunAll, &secvec.ModelStage{Model: m})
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
		if !c.ScreenHTTPFields(params, nil) {
			b.Fatal("batch unavailable")
		}
		b.ReportAllocs()
		b.ResetTimer()
		calls := runtime.NumCgoCall()
		for i := 0; i < b.N; i++ {
			if !c.ScreenHTTPFields(params, nil) {
				b.Fatal("batch unavailable")
			}
		}
		b.ReportMetric(float64(runtime.NumCgoCall()-calls)/float64(b.N), "cgo/op")
		b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(4*b.N), "ns/param")
	})
}
