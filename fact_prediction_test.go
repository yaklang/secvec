package secvec

import (
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

type retainedTestField struct {
	projectedField
	count int
}

func (v *retainedTestField) acceptField(x projectedField) { v.projectedField = x; v.count++ }

type retainedTestPrediction struct {
	fieldPrediction
	count int
}

func (r *retainedTestPrediction) acceptPrediction(x fieldPrediction) {
	r.fieldPrediction = x
	r.count++
}

func TestFactFieldScoring(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	var f fieldSession
	var r retainedTestPrediction
	out := fieldScorer{model: m, dst: &r}
	for _, tc := range []struct{ wire, value string }{{"n=20", "20"}, {"z=%37%37", "77"}, {"n=Tea", "Tea"}, {"key=ABC-2", "ABC-2"}} {
		b := []byte(tc.wire)
		if err := f.start(plans.FlowCookie, 13, &out); err != nil {
			t.Fatal(err)
		}
		if _, err := f.feed(b, true); err != nil {
			t.Fatal(err)
		}
		if f.coverage().incomplete() {
			t.Fatal("uncovered field", f.coverage())
		}
		clear(b)
		v := EmbedPayload2x([]byte(tc.value))
		if r.field.vector != v || r.field.origin.id.Part != plans.FlowCookieValue || !reflect.DeepEqual(r.prediction, m.PredictFast2x(v)) {
			t.Fatal("prediction mismatch", r.field.origin)
		}
	}
}

// Equal input and work unit in all stages. These are cumulative costs for
// a synthetic field projection. This does not time full HTTP enforcement.
func BenchmarkFactLayers(b *testing.B) {
	m, err := DefaultPayloadModel()
	if err != nil {
		b.Fatal(err)
	}
	plan := mustFieldPlan()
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
				var session fieldSession
				var projection retainedTestField
				var prediction retainedTestPrediction
				score := fieldScorer{model: m, dst: &prediction}
				var sink ragel.FlowSink
				if step != 0 {
					sink = &session.consumer
					session.consumer.dst = &projection
				}
				if step == 2 {
					session.consumer.dst = &score
				}
				run := func() {
					session.consumer.coverage = projectionCoverage{}
					if err := session.cursor.Reset(plan, tc.kind, 0, sink); err != nil {
						b.Fatal(err)
					}
					if n, e := session.feed(data, true); e != nil || n != len(data) || !session.cursor.Done() {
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
				b.ReportMetric(float64(session.cursor.Stats().Fields), "fields/op")
				b.ReportMetric(float64(session.consumer.coverage.projected), "vectors/op")
			})
		}
	}
}
