package secvec

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func semanticFixture() (body []byte, columns int) {
	le := binary.LittleEndian
	b := le.AppendUint32([]byte("SVSEMR01"), semanticReplicas)
	put := func(x float64) { b = le.AppendUint64(b, math.Float64bits(x)) }
	for _, v := range []float64{-.5, .5, -.5, .5, .25} {
		put(v)
	}
	for range semanticReplicas + 2 {
		put(1)
		put(0)
	}
	add := func(magic string, width, feature uint16) {
		f := viewMember(feature, 0)
		copy(f, magic)
		le.PutUint16(f[8:], width)
		f = rankSeal(f[:len(f)-sha256.Size])
		b = le.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	for range semanticReplicas {
		add("SVSEST01", uint16(semanticWidth), 19)
	}
	for range semanticReplicas {
		add("SVSEXP01", uint16(semanticWidth), 15)
	}
	columns = len(b)
	for j := range semanticSelect {
		b = le.AppendUint16(b, uint16(j+64))
	}
	add("SVSEMIX1", uint16(semanticWidth+semanticSelect), uint16(semanticWidth))
	put(-1)
	for i := range semanticBits {
		if i == 64 || i == 4095 {
			put(2)
		} else {
			put(0)
		}
	}
	return b, columns
}

func TestSemanticRankFormat(t *testing.T) {
	body, offset := semanticFixture()
	raw := rankSeal(bytes.Clone(body))
	m, err := DecodePayloadSemanticRankModel(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodePayloadViewRankModel(raw); err == nil {
		t.Fatal("wrong envelope")
	}
	clear(raw)
	var g ragel.FieldGrams
	var in semanticInput
	in.keys.encode(in.values[:semanticWidth])
	if m.lexical(&g) != -1 || m.support(&in, &g, -1) != -1 {
		t.Fatal("empty sketch")
	}
	g[1], g[63] = 1, 1<<63
	if s := m.lexical(&g); math.Abs(s-(-1+20/math.Sqrt(2))) > 1e-12 ||
		math.Abs(m.support(&in, &g, 1)-(s+2)/3) > 1e-12 {
		t.Fatal("bit selection, normalization or ownership")
	}
	bad := func(data []byte) {
		t.Helper()
		if f, e := DecodePayloadSemanticRankModel(data); f != nil || e == nil {
			t.Fatal("accepted malformed model")
		}
	}
	damaged := rankSeal(bytes.Clone(body))
	damaged[len(damaged)-1] ^= 1
	bad(damaged)
	bad(viewSet(viewMember(0, 0)))
	for _, end := range []int{0, 11, 12, 48, 96, offset - 1, offset + 2, len(body) - 8, len(body) - 1} {
		bad(rankSeal(bytes.Clone(body[:end])))
	}
	bad(rankSeal(append(bytes.Clone(body), 0)))
	for _, edit := range []func([]byte){
		func(b []byte) { b[8] = 1 },
		func(b []byte) { binary.LittleEndian.PutUint64(b[12:], math.Float64bits(2)) },
		func(b []byte) { binary.LittleEndian.PutUint64(b[52:], math.Float64bits(-1)) },
		func(b []byte) { binary.LittleEndian.PutUint64(b[60:], math.Float64bits(math.Inf(1))) },
		func(b []byte) { b[offset-8] ^= 1 },
		func(b []byte) { binary.LittleEndian.PutUint16(b[offset:], 4096) },
		func(b []byte) { copy(b[offset+2:], b[offset:offset+2]) },
		func(b []byte) { binary.LittleEndian.PutUint64(b[len(b)-8:], math.Float64bits(math.NaN())) },
	} {
		b := bytes.Clone(body)
		edit(b)
		bad(rankSeal(b))
	}
}

func TestSemanticRankCompatibility(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := semanticFixture()
	f, err := DecodePayloadSemanticRankModel(rankSeal(body))
	if err != nil {
		t.Fatal(err)
	}
	policy := DetectionPolicy{Source: PayloadSemanticRisk, AlertAt: .5}
	for _, text := range []string{"", "word", "red+blue%20sky", "plain%2520view", "missing%2", strings.Repeat("some text.\n\n", 2600), "red+blue%20sky"} {
		b := []byte(text)
		a, err := m.DetectPayloadResult(b, PayloadResultOptions{})
		if err != nil {
			t.Fatal(err)
		}
		r, q, err := m.DetectPayloadSemanticResult(b, f)
		if err != nil || a.Alert != r.Alert || a.Review != r.Review || a.Family != r.Family || a.Attribution != r.Attribution ||
			a.Evidence != r.Evidence || a.Coverage != r.Coverage || a.RiskScore != q.NativeRisk ||
			!reflect.DeepEqual(a.Confidence, r.Confidence) || r.AttackProbability != nil ||
			r.ShouldAlert(DetectionPolicy{}) != a.ShouldAlert(DetectionPolicy{}) || r.ShouldBlock(policy) {
			t.Fatal("changed native result", err)
		}
		if !a.Coverage.Complete {
			if !r.ShouldReview(policy) || q.Available || r.RiskSource != "" {
				t.Fatal("incomplete result")
			}
			continue
		}
		if r.RiskSource != PayloadSemanticRisk || r.ShouldReview(policy) != a.Review {
			t.Fatal("missing result")
		}
		if text == "red+blue%20sky" {
			if q.Terminal != 6 || !q.Available || q.Confirmation != .5 || r.Alert || !r.ShouldAlert(policy) ||
				r.Family != "" || r.Uncertainty&UnknownFamily == 0 || r.Evidence.Localized {
				t.Fatal("unattributed policy hit", q, r)
			}
		} else if text == "plain%2520view" {
			if q.Terminal != 1<<ragel.FieldDoublePercent || q.Strongest != ragel.FieldDoublePercent {
				t.Fatal("intermediate reading voted")
			}
		} else if r.Alert != r.ShouldAlert(policy) {
			t.Fatal("raw needs independent evidence")
		}
		if a.Coverage.Segments > 1 && q.Available {
			t.Fatal("pooled segments")
		}
	}
	small, err := DefaultPayloadModel64()
	if err != nil {
		t.Fatal(err)
	}
	if r, _, err := small.DetectPayloadSemanticResult([]byte("a"), f); err == nil || !r.ShouldReview(policy) {
		t.Fatal("unsupported lexical model")
	}
	if r, _, err := m.DetectPayloadSemanticResult(nil, nil); err == nil || !r.ShouldReview(policy) {
		t.Fatal("missing ranker")
	}
	if r, err := m.DetectPayloadWithGrams(nil, nil); err == nil || !r.Incomplete || !r.Review {
		t.Fatal("missing callback")
	}
}

func TestSemanticGuards(t *testing.T) {
	body, _ := semanticFixture()
	m, err := DecodePayloadSemanticRankModel(rankSeal(body))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		alter func(*PayloadDetection, *PayloadSemanticRanking, *PVec2x)
		keep  bool
	}{
		{func(*PayloadDetection, *PayloadSemanticRanking, *PVec2x) {}, false},
		{func(_ *PayloadDetection, q *PayloadSemanticRanking, _ *PVec2x) { q.Expression = -1 }, true},
		{func(_ *PayloadDetection, q *PayloadSemanticRanking, _ *PVec2x) { q.Confirmation = 0 }, true},
		{func(r *PayloadDetection, _ *PayloadSemanticRanking, _ *PVec2x) { r.Evidence.Localized = true }, true},
		{func(r *PayloadDetection, _ *PayloadSemanticRanking, _ *PVec2x) { r.Prediction.AllowlistVetoed = true }, true},
		{func(r *PayloadDetection, _ *PayloadSemanticRanking, _ *PVec2x) { r.Prediction.IsOOD = true }, true},
		{func(r *PayloadDetection, _ *PayloadSemanticRanking, _ *PVec2x) { r.Source = PayloadFromBehavior }, true},
		{func(r *PayloadDetection, _ *PayloadSemanticRanking, _ *PVec2x) { r.Source = PayloadFromChain }, true},
		{func(_ *PayloadDetection, _ *PayloadSemanticRanking, v *PVec2x) { v[DimPrimSQLDML] = .01 }, true},
		{func(_ *PayloadDetection, q *PayloadSemanticRanking, _ *PVec2x) { q.Terminal = 2; q.Support = -1 }, true},
		{func(_ *PayloadDetection, q *PayloadSemanticRanking, v *PVec2x) {
			q.Terminal = 2
			q.Support = -1
			v[Dim2xEvasionPackerObfusc] = .9
		}, false},
		{func(_ *PayloadDetection, q *PayloadSemanticRanking, v *PVec2x) {
			q.Terminal = 2
			q.Support = -1
			q.AllStructured = true
			v[DimPrimSQLDML] = .8
		}, true},
		{func(_ *PayloadDetection, q *PayloadSemanticRanking, _ *PVec2x) { q.Available = false; q.Limited = 1 }, true},
	} {
		q := PayloadSemanticRanking{Available: true, Confirmation: -1, Support: 1, Expression: 2}
		r := PayloadDetection{Alert: true, Source: PayloadFromModel}
		var v PVec2x
		test.alter(&r, &q, &v)
		out := DetectionResult{Alert: true, RiskScore: 1}
		q.combine(&out, &r, v)
		if (m.order(out.RiskScore, &q) >= .5) != test.keep || !out.Alert || out.Review {
			t.Fatal("native boundary changed", r.Source, q, test.keep)
		}
	}
	for _, rank := range []float64{0, math.Nextafter(.5, 0), .5, 1} {
		for _, margin := range []float64{-1e6, 0, 1e6} {
			q := PayloadSemanticRanking{Available: true, Confirmation: margin}
			if score := m.order(rank, &q); !(score >= 0 && score <= 1) || (score >= .5) != (rank >= .5) {
				t.Fatal("reordered across policy cut", rank, score)
			}
		}
	}
}

// A mixed bundle must still encode keys for the compiled head even when
// every other replica uses direct float comparisons. Exercise both ends
// of the lexical suffix and an interior split below the root.
func TestSemanticJointProjection(t *testing.T) {
	// Preserve comparability of the public model type.
	var _ map[PayloadSemanticRankModel]struct{}
	body, offset := semanticFixture()
	start := offset + 2*semanticSelect
	le := binary.LittleEndian
	end := start + 4 + int(le.Uint32(body[start:]))
	joint := bytes.Clone(body[start+4 : start+4+44])
	le.PutUint16(joint[10:], 8)
	for i := 0; i < 8; i++ {
		joint = append(joint, 13)
		for j := 0; j < 13; j++ {
			if j < 6 {
				feature := []int{19, semanticWidth, semanticWidth + 71, semanticWidth + semanticSelect - 1}[(i+j)%4]
				joint = le.AppendUint16(joint, uint16(feature))
				joint = le.AppendUint64(append(joint, byte(2*j+1), byte(2*j+2)), math.Float64bits(.5))
			} else {
				joint = le.AppendUint16(joint, httpParamLeaf)
				joint = le.AppendUint64(append(joint, 0, 0), math.Float64bits(float64(j-9)/13))
			}
		}
	}
	joint = rankSeal(joint)
	raw := le.AppendUint32(bytes.Clone(body[:start]), uint32(len(joint)))
	raw = append(append(raw, joint...), body[end:]...)
	m, err := DecodePayloadSemanticRankModel(rankSeal(raw))
	if err != nil {
		t.Fatal(err)
	}
	ref, err := decodeForest(joint, "SVSEMIX1", semanticWidth+semanticSelect, semanticWidth+semanticSelect, true)
	if err != nil {
		t.Fatal(err)
	}
	if !m.needsKeys || m.joint.fallback != nil || m.usedCount != 3 {
		t.Fatal("missing compiled splits")
	}
	var x semanticInput
	for i := 0; i < 16; i++ {
		var g ragel.FieldGrams
		for k, col := range []int{0, 71, semanticSelect - 1} {
			if i&(1<<k) != 0 {
				bit := m.columns[col]
				g[bit/64] |= 1 << (bit % 64)
			}
		}
		x.values[19] = float32(i >> 3)
		x.keys.encode(x.values[:semanticWidth])
		full := x.values
		for j, bit := range m.columns {
			full[semanticWidth+j] = float32(g[bit/64] >> (bit % 64) & 1)
		}
		want := (m.standardize(semanticReplicas, ref.margin(full[:])) + .25 + m.standardize(semanticReplicas+1, m.lexical(&g))) / 3
		if got := m.support(&x, &g, .25); math.Float64bits(got) != math.Float64bits(want) {
			t.Fatalf("case %d got %v want %v", i, got, want)
		}
	}
}
