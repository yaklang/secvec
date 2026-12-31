package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// Each contract input is delivered once. Retain only value facts outside
// ObserveActions; in particular no action handle, reader, or byte slice.
type contractPayload struct {
	field       FieldResult
	observation PayloadObservation
	stats       ragel.StreamStats
	content     ContentObservation
	literal     LiteralObservation
	sum         segmentSummary
	partitions  int
	vector      PVec2x
	pre         payloadCues
}

func captureContractPayload(t testing.TB, raw []byte) contractPayload {
	t.Helper()
	return captureContractUsing(t, new(FieldSession), raw)
}

func captureContractUsing(t testing.TB, session *FieldSession, raw []byte) contractPayload {
	t.Helper()
	return captureContractInterval(t, session, raw, nil)
}

func captureContractInterval(t testing.TB, session *FieldSession, raw []byte, check func(ragel.FlowActions)) (out contractPayload) {
	t.Helper()
	p, err := standaloneActions()
	if err != nil {
		t.Fatal(err)
	}
	fields, deliveries := 0, 0
	if err := session.ResetPayloadFacts(0, func(r FieldResult) {
		fields++
		out.field = r
	}); err != nil {
		t.Fatal(err)
	}
	if err := session.ObserveActions(func(f FieldActionFacts) {
		deliveries++
		a := f.Actions
		out.stats = a.Statistics()
		if f.Start != 0 || f.End != len(raw) || a.Status() != 0 || out.stats.BytesTotal != len(raw) {
			t.Fatalf("source [%d,%d) action width=%d status=%v want=%d", f.Start, f.End, out.stats.BytesTotal, a.Status(), len(raw))
		}
		if !out.observation.Capture(f) || !out.content.Capture(a, summaryDecodeBytes) || !out.literal.Capture(a) {
			t.Fatalf("missing detached field evidence (state=%d missing=%#x)", f.State, f.Missing)
		}
		if check != nil {
			check(a)
		}
		out.partitions = a.Partitions().Count()
		in := p.inputs(&out.stats, a.Results())
		span := SegmentSpan{Start: f.Start, End: f.End}
		if part, ok := a.Partitions().At(0); ok && out.partitions == 1 {
			span = partSpan(part)
		}
		out.sum, _ = in.summarize(span, 0, in.outerJSON(ragel.TrackRaw), a.Coordinates())
	}); err != nil {
		t.Fatal(err)
	}
	used, err := session.Feed(raw, true)
	cov := session.Coverage()
	if err != nil || used != len(raw) || !cov.Done || fields != 1 || deliveries != 1 || out.field.Facts.RawStart != 0 || out.field.Facts.RawEnd != len(raw) {
		t.Fatalf("consumed %d/%d, fields=%d actions=%d range=[%d,%d) coverage=%+v err=%v", used, len(raw), fields, deliveries, out.field.Facts.RawStart, out.field.Facts.RawEnd, cov, err)
	}
	v, ok := out.field.Vector()
	if !ok {
		t.Fatalf("no model row (state=%d)", out.field.State)
	}
	out.vector, ok = out.observation.Vector()
	if !ok || !out.vector.SameBits(&v) {
		t.Fatalf("retained payload projection mismatch (available=%v)", ok)
	}
	out.pre = payloadSignals(&out.vector)
	return out
}
