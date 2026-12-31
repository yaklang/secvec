package secvec

import (
	"bytes"
	"github.com/yaklang/minirehs/ragel"
	"reflect"
	"testing"
)

// Observe every real prediction, including losing intervals. Reset just
// the winner before the commit, leaving the request's reuse state intact.
type contractPredictionObserver struct {
	*payloadIntervals
	observe func(ragel.IntervalDelivery)
}

func (c *contractPredictionObserver) CommitPartition(ev ragel.IntervalDelivery, local ragel.LocalWindow) {
	c.selected = false
	c.payloadIntervals.CommitPartition(ev, local)
	c.observe(ev)
}

func TestDocumentPredictionContext(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	raw := bytes.Repeat([]byte("Notes\n\n~~~go\nprint(3)\n~~~\n\n"), 10)
	// Build the reference without the production prediction path. Its
	// lexical head acquires the spelling directly from the original input.
	type row struct {
		start, end int
		final      ragel.ContextFlag
		prediction Prediction
		summary    segmentSummary
		vector     PVec2x
	}
	var ref []row
	contractIntervals(t, raw, func(r *contractInterval) {
		start, end := r.event.Span.Start, r.event.Span.End
		want := m.predictWithPayload(r.vector[:], raw[start:end], false, true)
		ref = append(ref, row{start, end, r.event.Parent.FinalContext(), want, r.z.seed.sum, r.vector})
	})
	layout, err := compiledPayloadDetectPlan()
	if err != nil {
		t.Fatal(err)
	}
	p, err := standaloneActions()
	if err != nil {
		t.Fatal(err)
	}
	var z payloadIntervals
	var reuse payloadPredictionFacts
	reuse.reset()
	defer reuse.reset()
	var vector PVec2x
	seen, visits := 0, 0
	obs := payloadStructureObserver{options: ragel.SyntaxOptions{Languages: ragel.SyntaxAll}, visit: func(s PayloadStructure) {
		if visits >= len(ref) || s.Offset != ref[visits].start || s.Offset+s.Length != ref[visits].end {
			t.Fatalf("unexpected structure interval %d", visits)
		}
		vector = s.Lexical
		visits++
	}}
	z.buf = new(structureBuffers)
	z.reset(p, m, ContentOff, nil, nil, &obs, nil, len(raw))
	defer z.release()
	receiver := contractPredictionObserver{payloadIntervals: &z, observe: func(ev ragel.IntervalDelivery) {
		if seen >= len(ref) || ev.Index != seen || visits != seen+1 || !z.selected || z.failed {
			t.Fatalf("missing committed prediction at %d", seen)
		}
		r := &ref[seen]
		var sig *lexicalSignal
		if m.lexical != nil {
			sig = &z.signal
		}
		cached := reuse.predict(m, &vector, sig, nil)
		if !reflect.DeepEqual(cached, r.prediction) {
			t.Fatalf("reused prediction does not match raw-input reference at %d", seen)
		}
		if ev.Span.Start != r.start || ev.Span.End != r.end || !reflect.DeepEqual(z.best.Prediction, r.prediction) || z.seed.sum != r.summary || !identicalVector(&vector, &r.vector) || z.init != r.final {
			t.Fatalf("mismatch at %+v (context %d)", ev.Span, z.init)
		}
		seen++
	}}
	status, err := z.stream.Deliver(layout, raw, obs.options, &receiver)
	if err != nil || status.Status != 0 || seen != len(ref) || status.Intervals != seen || status.Bytes != len(raw) {
		t.Fatalf("scan %d/%d intervals=%d/%d: %v", status.Bytes, len(raw), seen, len(ref), err)
	}
	if hits := reuse.predictionHits(); hits <= 0 {
		t.Fatalf("scan %d/%d, %d hits", status.Bytes, len(raw), hits)
	}
}
