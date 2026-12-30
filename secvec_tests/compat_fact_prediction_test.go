package secvec_tests

import (
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
)

type retainedTestField struct {
	secvec.ProjectedField
	count int
}

func (v *retainedTestField) AcceptProjection(x secvec.ProjectedField) {
	v.ProjectedField = x
	v.count++
}

type retainedTestPrediction struct {
	secvec.FieldPrediction
	count int
}

func (r *retainedTestPrediction) AcceptPrediction(x secvec.FieldPrediction) {
	r.FieldPrediction = x
	r.count++
}

func TestFactFieldScoring(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	var f secvec.FieldSession
	var r retainedTestPrediction
	out := secvec.FieldScorer{Model: m, Dst: &r}
	for _, tc := range []struct{ wire, value string }{{"n=20", "20"}, {"z=%37%37", "77"}, {"n=Tea", "Tea"}, {"key=ABC-2", "ABC-2"}} {
		b := []byte(tc.wire)
		if err := f.ResetProjection(plans.FlowCookie, 13, &out); err != nil {
			t.Fatal(err)
		}
		if _, err := f.Feed(b, true); err != nil {
			t.Fatal(err)
		}
		if f.Coverage().Incomplete() {
			t.Fatal("uncovered field", f.Coverage())
		}
		clear(b)
		v := secvec.EmbedPayload2x([]byte(tc.value))
		if r.Field.Vector != v || r.Field.Origin.Identity.Part != plans.FlowCookieValue || !reflect.DeepEqual(r.Prediction, m.PredictFast2x(v)) {
			t.Fatal("prediction mismatch", r.Field.Origin)
		}
	}
}

// Equal input and work unit in all stages. These are cumulative costs for
// a synthetic field projection. This does not time full HTTP enforcement.
func BenchmarkFactLayers(b *testing.B) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		b.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		kind ragel.FlowKind
		wire string
	}{
		{"Cookie", plans.FlowCookie, "n=20; z=%37%37; color=Tea"},
		{"Request", plans.FlowRequest, "POST /?n=20 HTTP/1.1\r\nCookie: z=%37%37; color=Tea\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 4\r\n\r\nx=12"},
	} {
		data := []byte(tc.wire)
		for step, label := range []string{"FramingAndFacts", "AddProjection", "AddFieldModel"} {
			b.Run(tc.name+"/"+label, func(b *testing.B) {
				var session secvec.FieldSession
				var projection retainedTestField
				var prediction retainedTestPrediction
				score := secvec.FieldScorer{Model: m, Dst: &prediction}
				var sink secvec.ProjectionSink
				if step != 0 {

					sink = &projection
				}
				if step == 2 {
					sink = &score
				}
				run := func() {
					var err error
					if step == 0 {
						err = session.ResetFacts(tc.kind, 0)
					} else {
						err = session.ResetProjection(tc.kind, 0, sink)
					}
					if err != nil {
						b.Fatal(err)
					}
					if n, e := session.Feed(data, true); e != nil || n != len(data) || !session.Coverage().Done {
						b.Fatal(n, e)
					}
				}
				run()
				if step == 1 && projection.count == 0 || step == 2 && prediction.count == 0 {
					b.Fatal("missing projections")
				}
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					run()
				}
				b.StopTimer()
				b.ReportMetric(float64(session.Coverage().Flow.Fields), "fields/op")
				b.ReportMetric(float64(session.Coverage().Projected), "vectors/op")
			})
		}
	}
}

func TestFieldScorerConfiguration(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	var session secvec.FieldSession
	var sink retainedTestPrediction
	for _, invalid := range []*secvec.FieldScorer{nil, {Model: m}, {Dst: &sink}} {
		if err := session.ResetProjection(plans.FlowCookie, 0, invalid); err == nil {
			t.Fatal("incomplete scoring configuration accepted")
		}
	}
	configured := secvec.FieldScorer{Model: m, Dst: &sink}
	if err := session.ResetProjection(plans.FlowCookie, 0, &configured); err != nil {
		t.Fatal(err)
	}
	configured.AcceptProjection(secvec.ProjectedField{Partial: true})
	if sink.count != 0 {
		t.Fatal("partial field was scored")
	}
	if _, err := session.Feed([]byte("status=7"), true); err != nil || sink.count == 0 {
		t.Fatal("no prediction after reset", err)
	}
}
