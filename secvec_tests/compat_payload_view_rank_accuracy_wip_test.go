//go:build secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"reflect"
	"strings"
	"testing"
)

func TestInterpretationAlternatives(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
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
		var s secvec.PayloadInterpretations
		r, err := m.DetectPayloadWithInterpretations([]byte(x.raw), secvec.PayloadInterpretationOptions(), func(p secvec.PayloadInterpretation) { s[p.Encoding] = p.Interpretation })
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
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	f, err := secvec.DecodePayloadViewRankModel(viewSet(viewMember(88+19, 0)))
	if err != nil {
		t.Fatal(err)
	}
	policy := secvec.DetectionPolicy{Source: secvec.PayloadViewRisk, AlertAt: .5}
	for _, text := range []string{"hello", "red+blue%20sky", "red%2520sky", "red%2", strings.Repeat("many words and lines.\n\n", 1600), "", "red+blue%20sky"} {
		b := []byte(text)
		r, q, err := m.DetectPayloadViewResult(b, f)
		a, e := m.DetectPayloadResult(b, secvec.PayloadResultOptions{})
		if e != nil || err != nil || r.Coverage != a.Coverage || r.Alert != a.Alert || r.Review != a.Review || r.Family != a.Family ||
			r.Attribution != a.Attribution || r.Evidence != a.Evidence || !reflect.DeepEqual(r.Confidence, a.Confidence) ||
			r.AttackProbability != nil || q.NativeRisk != a.RiskScore || r.ShouldAlert(secvec.DetectionPolicy{}) != a.ShouldAlert(secvec.DetectionPolicy{}) {
			t.Fatal("native result changed", err, e)
		}
		if text == "" {
			if r.RiskSource != "" || !r.ShouldReview(policy) || q.Available {
				t.Fatal("empty input")
			}
			continue
		}
		if r.RiskSource != secvec.PayloadViewRisk {
			t.Fatal("wrong source")
		}
		if text == "red+blue%20sky" || text == "red%2520sky" {
			if !q.Available || q.Support != 1.5 || q.Confirmation != .5 || r.Uncertainty&secvec.AmbiguousContext == 0 || !r.ShouldAlert(policy) || r.ShouldBlock(policy) {
				t.Fatalf("agreement %+v %+v", r, q)
			}
			if text == "red+blue%20sky" && (r.Alert || r.Family != "" || r.Uncertainty&secvec.UnknownFamily == 0) {
				t.Fatal("a ranking-only alert needs an explicit unknown family")
			}
		} else if q.Available || r.ShouldAlert(policy) != r.Alert {
			t.Fatal("unsupported value changed sides")
		}
	}
	small, err := secvec.DefaultPayloadModel64()
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []struct {
		m *secvec.Model
		f *secvec.PayloadViewRankModel
	}{{nil, f}, {small, f}, {m, nil}, {m, &secvec.PayloadViewRankModel{}}} {
		r, _, err := bad.m.DetectPayloadViewResult([]byte("abc"), bad.f)
		if err == nil || !r.Review || r.Coverage.Complete || r.RiskSource != "" {
			t.Fatal("invalid model")
		}
	}
}

func TestPayloadViewDisagreement(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	f, err := secvec.DecodePayloadViewRankModel(viewSet(viewMember(88+15, 0)))
	if err != nil {
		t.Fatal(err)
	}
	var views secvec.PayloadReadings
	var wire secvec.PVec2x
	s, err := ragel.NewSyntaxState(secvec.PayloadInterpretationOptions(), nil)
	if err != nil {
		t.Fatal(err)
	}
	s.Push([]byte("++++%20"))
	s.Finish()
	for i := range views {
		views[i], _ = s.FieldView(ragel.FieldEncoding(i))
	}
	var q secvec.PayloadViewRanking
	q, err = f.RankViews(&wire, &views)
	if err != nil {
		t.Fatal(err)
	}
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
	q = secvec.PayloadViewRanking{}
	q, err = f.RankViews(&wire, &views)
	if err != nil {
		t.Fatal(err)
	}
	if q.Available || q.Limited != 1<<ragel.FieldForm || q.Terminal != 6 {
		t.Fatal("incomplete alternative was ignored", q)
	}
}
