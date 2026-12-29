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

func projectTestColumn(t *testing.T, ws *embedWorkspace, a ragel.FlowActions, sp SegmentSpan, profile SensitivityProfile) (segmentSummary, PVec2x) {
	t.Helper()
	p, e := standaloneActions()
	if e != nil {
		t.Fatal(e)
	}
	st := a.Statistics()
	var c detectionColumn
	c.project(p, a, segmentPolicy{sp: sp, whole: sp.End - sp.Start, profile: profile, unclosed: st.LexUnclosedQuote, imbalance: st.LexBracketImb, outer: ws.docOuterJSON}, 0, 0, ws.keepTypeEvidence)
	if c.missing != 0 {
		t.Fatalf("missing projected properties %#x", c.missing)
	}
	ws.witness, ws.operators, ws.cv = c.witness, c.operators, c.canonical
	return c.summary, c.vector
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
