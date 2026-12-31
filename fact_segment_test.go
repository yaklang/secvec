package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// The reference projection subscribes on the very scan supplying its
// primitive counters. A caller may explicitly select the pure Go program.
func scanTestColumn(t *testing.T, p *ragel.Program, b []byte, opts ragel.StreamOptions, sc *ragel.Scratch) ragel.FlowActions {
	t.Helper()
	// The full projection subscribes to narrowed evidence too; a
	// morphology-only subscriber deliberately omits this independent output.
	opts.NarrowingText, opts.NarrowingMask = ghostNarrowText, ghostNarrowMask
	var sub ragel.ColumnSubscription
	_, a, e := sub.Scan(p, segmentLanguages(), b, 0, opts, sc)
	if e != nil {
		t.Fatal(e)
	}
	return a
}

// Use the actual interval projection on the supplied delivery. The retained
// numeric facts are independently useful to white-box primitive checks.
func projectTestColumn(t *testing.T, captured *coordinateFacts, a ragel.FlowActions, sp SegmentSpan, profile SensitivityProfile) (segmentSummary, PVec2x) {
	t.Helper()
	p, err := standaloneActions()
	if err != nil {
		t.Fatal(err)
	}
	st := a.Statistics()
	sum, _ := p.inputs(&st, a.Results()).summarize(sp, 0, false, a.Coordinates())
	d := segmentPolicy{sp: sp, whole: sp.End - sp.Start, profile: profile, unclosed: st.LexUnclosedQuote, imbalance: st.LexBracketImb, retain: captured}
	v, missing := p.vector(a, d, sum)
	if missing != 0 {
		t.Fatalf("missing projected properties %#x", missing)
	}
	return sum, v
}

func TestRecordFormatCoordinates(t *testing.T) {
	for _, p := range []struct {
		f    vecplan.RecordFormats
		want SerializedContentFlags
	}{
		{vecplan.NativeObject, SerializedJavaNative}, {vecplan.RPCObject, SerializedJavaHessian},
		{vecplan.TypedObject, SerializedJavaJSONPoly}, {vecplan.MarkupObject, SerializedJavaXML},
		{vecplan.CountedObject, SerializedPHPObject}, {vecplan.ArchiveObject, SerializedPharArchive},
		{vecplan.StackObject, SerializedPythonPickle}, {vecplan.FrameworkObject, SerializedDotNet},
		{vecplan.MarshalObject, SerializedRubyMarshal},
	} {
		var w segmentWitness
		w.record(ragel.TrackRaw, vecplan.RecordEvidence{Formats: p.f, Condition: vecplan.OpaqueRecord})
		if w.raw.serialized != p.want || w.rawOK || w.raw.isThreat {
			t.Errorf("format %#x: %+v", p.f, w.raw)
		}
	}
}
