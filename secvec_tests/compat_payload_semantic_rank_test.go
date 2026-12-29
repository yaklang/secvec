package secvec_tests

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func semanticFixture() (body []byte, columns int) {
	// The v1 fixture has three replicas and 192 selected gram columns.
	const semanticReplicas, semanticSelect = 3, 192
	const semanticWidth = len(secvec.InterpretationVector{})
	const semanticBits = 64 * len(ragel.FieldGrams{})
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

func TestSemanticRankCompatibility(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := semanticFixture()
	f, err := secvec.DecodePayloadSemanticRankModel(rankSeal(body))
	if err != nil {
		t.Fatal(err)
	}
	policy := secvec.DetectionPolicy{Source: secvec.PayloadSemanticRisk, AlertAt: .5}
	for _, text := range []string{"", "word", "red+blue%20sky", "plain%2520view", "missing%2", strings.Repeat("some text.\n\n", 2600), "red+blue%20sky"} {
		b := []byte(text)
		a, err := m.DetectPayloadResult(b, secvec.PayloadResultOptions{})
		if err != nil {
			t.Fatal(err)
		}
		r, q, err := m.DetectPayloadSemanticResult(b, f)
		if err != nil || a.Alert != r.Alert || a.Review != r.Review || a.Family != r.Family || a.Attribution != r.Attribution ||
			a.Evidence != r.Evidence || a.Coverage != r.Coverage || a.RiskScore != q.NativeRisk ||
			!reflect.DeepEqual(a.Confidence, r.Confidence) || r.AttackProbability != nil ||
			r.ShouldAlert(secvec.DetectionPolicy{}) != a.ShouldAlert(secvec.DetectionPolicy{}) || r.ShouldBlock(policy) {
			t.Fatal("changed native result", err)
		}
		if !a.Coverage.Complete {
			if !r.ShouldReview(policy) || q.Available || r.RiskSource != "" {
				t.Fatal("incomplete result")
			}
			continue
		}
		if r.RiskSource != secvec.PayloadSemanticRisk || r.ShouldReview(policy) != a.Review {
			t.Fatal("missing result")
		}
		if text == "red+blue%20sky" {
			if q.Terminal != 6 || !q.Available || q.Confirmation != .5 || r.Alert || !r.ShouldAlert(policy) ||
				r.Family != "" || r.Uncertainty&secvec.UnknownFamily == 0 || r.Evidence.Localized {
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
	small, err := secvec.DefaultPayloadModel64()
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
