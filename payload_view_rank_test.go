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

func viewMember(feature uint16, bias float64) []byte {
	le := binary.LittleEndian
	b := le.AppendUint16([]byte("SVVROL01"), uint16(viewRankWidth))
	b = le.AppendUint16(b, 1)
	for _, v := range []float64{bias, -.5, 0, .5} {
		b = le.AppendUint64(b, math.Float64bits(v))
	}
	b = le.AppendUint16(append(b, 3), feature)
	b = le.AppendUint64(append(b, 1, 2), math.Float64bits(.5))
	for _, v := range []float64{-1, 1} {
		b = le.AppendUint16(b, httpParamLeaf)
		b = le.AppendUint64(append(b, 0, 0), math.Float64bits(v))
	}
	return rankSeal(b)
}
func viewSet(data ...[]byte) []byte {
	b := roleSet(data...)
	copy(b, "SVVRNK01")
	return rankSeal(b[:len(b)-sha256.Size])
}

func TestPayloadViewFormat(t *testing.T) {
	for _, f := range []uint16{0, 87, 88, 254, 255, 256, 471, 472, 855} {
		b := viewSet(viewMember(f, -2), viewMember(f, 0), viewMember(f, 2))
		m, err := DecodePayloadViewRankModel(b)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = DecodePayloadRankModel(b); err == nil {
			t.Fatal("wrong model type")
		}
		clear(b)
		var x [viewRankWidth]float32
		x[f] = .5
		if lo, hi := m.margins(&x); lo != -.5 || hi != -1.5 {
			t.Fatal(f, lo, hi)
		}
		x[f] = math.Nextafter32(.5, 1)
		if lo, hi := m.margins(&x); lo != 1.5 || hi != .5 {
			t.Fatal(f, lo, hi)
		}
	}
	a := viewMember(0, 0)
	b := viewSet(a)
	trailing := rankSeal(append(bytes.Clone(b[:len(b)-sha256.Size]), 0))
	b[len(b)-1] ^= 1
	a[12] ^= 1
	for _, bad := range [][]byte{nil, b, trailing, viewSet(), viewSet(a), viewSet(a, a), viewSet(rankFixture(0)), viewSet(viewMember(856, 0)), viewSet(viewMember(128, math.NaN()))} {
		if v, err := DecodePayloadViewRankModel(bad); err == nil || v != nil {
			t.Fatal("accepted invalid view ranker")
		}
	}
}

func TestInterpretationAlternatives(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	const (
		percent = 1 << ragel.FieldPercent
		form    = 1 << ragel.FieldForm
		json    = 1 << ragel.FieldJSONString
		b64     = 1 << ragel.FieldPercentBase64
		double  = 1 << ragel.FieldDoublePercent
		html    = 1 << ragel.FieldHTMLReferences
	)
	for _, x := range []struct {
		raw      string
		all, end ragel.FieldSet
	}{
		{"plain words", 0, 0}, {"red+green", 0, 0}, {"blue%20sky", percent, percent},
		{"red+blue%20sky", percent | form, percent | form}, {"red%2520sky", percent | double, double},
		{"blue%2", 0, 0}, {"red%20blue and green", 0, 0}, {`title\u0020blue`, json, json},
		{`A&amp;B`, html, html}, {`A&B`, 0, 0}, {"Ymx1ZQ==", b64, b64}, {"Ymx1ZQ%3D%3D", percent | b64, b64},
		{"AAECAw==", 0, 0}, {"QWJj", 0, 0}, {`A&amp;\u0020B`, json | html, json | html},
	} {
		var s PayloadInterpretations
		r, err := m.DetectPayloadWithInterpretations([]byte(x.raw), PayloadInterpretationOptions(), func(p PayloadInterpretation) { s[p.Encoding] = p.Interpretation })
		if err != nil || r.Segments != 1 {
			t.Fatal("expected a single value", err)
		}
		all, end := s.Alternatives()
		if all != x.all || end != x.end {
			t.Fatal(x.raw, all, end)
		}
	}
}

func TestPayloadViewRanking(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	f, err := DecodePayloadViewRankModel(viewSet(viewMember(88+19, 0)))
	if err != nil {
		t.Fatal(err)
	}
	policy := DetectionPolicy{Source: PayloadViewRisk, AlertAt: .5}
	for _, text := range []string{"hello", "red+blue%20sky", "red%2520sky", "red%2", strings.Repeat("many words and lines.\n\n", 1600), "", "red+blue%20sky"} {
		b := []byte(text)
		r, q, err := m.DetectPayloadViewResult(b, f)
		a, e := m.DetectPayloadResult(b, PayloadResultOptions{})
		if e != nil || err != nil || r.Coverage != a.Coverage || r.Alert != a.Alert || r.Review != a.Review || r.Family != a.Family ||
			r.Attribution != a.Attribution || r.Evidence != a.Evidence || !reflect.DeepEqual(r.Confidence, a.Confidence) ||
			r.AttackProbability != nil || q.NativeRisk != a.RiskScore || r.ShouldAlert(DetectionPolicy{}) != a.ShouldAlert(DetectionPolicy{}) {
			t.Fatal("native result changed", err, e)
		}
		if text == "" {
			if r.RiskSource != "" || !r.ShouldReview(policy) || q.Available {
				t.Fatal("empty input")
			}
			continue
		}
		if r.RiskSource != PayloadViewRisk {
			t.Fatal("wrong source")
		}
		if text == "red+blue%20sky" || text == "red%2520sky" {
			if !q.Available || q.Support != 1.5 || q.Confirmation != .5 || r.Uncertainty&AmbiguousContext == 0 || !r.ShouldAlert(policy) || r.ShouldBlock(policy) {
				t.Fatalf("agreement %+v %+v", r, q)
			}
			if text == "red+blue%20sky" && (r.Alert || r.Family != "" || r.Uncertainty&UnknownFamily == 0) {
				t.Fatal("a ranking-only alert needs an explicit unknown family")
			}
		} else if q.Available || r.ShouldAlert(policy) != r.Alert {
			t.Fatal("unsupported value changed sides")
		}
	}
	small, err := DefaultPayloadModel64()
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []struct {
		m *Model
		f *PayloadViewRankModel
	}{{nil, f}, {small, f}, {m, nil}, {m, &PayloadViewRankModel{}}} {
		r, _, err := bad.m.DetectPayloadViewResult([]byte("abc"), bad.f)
		if err == nil || !r.Review || r.Coverage.Complete || r.RiskSource != "" {
			t.Fatal("invalid model")
		}
	}
}

func TestPayloadViewDisagreement(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	f, err := DecodePayloadViewRankModel(viewSet(viewMember(88+15, 0)))
	if err != nil {
		t.Fatal(err)
	}
	var views payloadReadings
	var wire PVec2x
	s, err := ragel.NewSyntaxState(PayloadInterpretationOptions(), nil)
	if err != nil {
		t.Fatal(err)
	}
	s.Push([]byte("++++%20"))
	s.Finish()
	for i := range views {
		views[i], _ = s.FieldView(ragel.FieldEncoding(i))
	}
	var q PayloadViewRanking
	f.observe(&wire, &views, &q)
	if !q.Available || q.Support != 1.5 || q.Confirmation != -1.5 ||
		q.Strongest != ragel.FieldPercent || q.WeakestTerminal != ragel.FieldForm {
		t.Fatalf("expected competing interpretations, got %+v", q)
	}
	_, actual, err := m.DetectPayloadViewResult([]byte("++++%20"), f)
	if err != nil || actual.Candidates != q.Candidates || actual.Terminal != q.Terminal ||
		actual.Support != q.Support || actual.Confirmation != q.Confirmation {
		t.Fatal("ranker disagrees with borrowed views", err)
	}
	mapping := *views[ragel.FieldForm].Mapping
	mapping.Mapped--
	views[ragel.FieldForm].Mapping = &mapping
	q = PayloadViewRanking{}
	f.observe(&wire, &views, &q)
	if q.Available || q.Limited != 1<<ragel.FieldForm || q.Terminal != 6 {
		t.Fatal("incomplete alternative was ignored", q)
	}
}

func TestPayloadViewCombination(t *testing.T) {
	const pack = Dim2xEvasionPackerObfusc
	policy := DetectionPolicy{Source: PayloadViewRisk, AlertAt: .5}
	for j := 0; j < 11; j++ {
		base := PayloadDetection{Alert: true, Source: PayloadFromModel}
		x := PVec2x{pack: .92, Dim2xMultiPrimConfirm: 1, Dim2xShortProbeRisk: .9}
		q := PayloadViewRanking{Available: true, Support: -1, Confirmation: -2}
		switch j {
		case 1:
			base.Source = PayloadFromBehavior
		case 2:
			base.Evidence.Localized = true
		case 3:
			base.Evidence.InCodeFence = true
		case 4:
			x[DimPrimSQLFunc] = x[pack]
		case 5:
			x[DimEvasionUnicodeSplit] = 1
		case 6:
			base.Prediction.IsOOD = true
		case 7:
			base.Prediction.AllowlistVetoed = true
		case 8:
			q.Support = 0
		case 9:
			q.Available = false
			q.Limited = 1
		case 10:
			q.Support = -math.SmallestNonzeroFloat64
		}
		r := DetectionResult{Alert: true, RiskScore: .8, Coverage: DetectionCoverage{Complete: true}}
		q.combine(&r, &base, x)
		if !r.Alert || r.ShouldAlert(policy) != (j != 0 && j != 10) || r.ShouldReview(policy) {
			t.Fatal(j, r.RiskScore)
		}
	}
	q := PayloadViewRanking{Available: true, Confirmation: -math.SmallestNonzeroFloat64}
	r := DetectionResult{Coverage: DetectionCoverage{Complete: true}}
	q.combine(&r, &PayloadDetection{}, PVec2x{})
	if r.ShouldAlert(policy) {
		t.Fatal("negative margin rounded up")
	}
}
