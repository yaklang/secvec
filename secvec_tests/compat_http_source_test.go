//go:build minirehs_regions

package secvec_tests

import (
	"reflect"
	"slices"

	"testing"

	"github.com/yaklang/secvec"
)

func sourceCheck(t *testing.T, cfg secvec.HTTPMultiConfig, w *secvec.HTTPRegionWorkspace, raw []byte, m *secvec.HTTPSourceMap) (secvec.HTTPDetection, []secvec.HTTPFieldTrace) {
	t.Helper()
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	var plain secvec.HTTPRegionWorkspace
	defer plain.Close()
	want, fields, spans, err := d.DetectSpanTraceInto(raw, cfg, nil, &plain, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, mapped, err := d.DetectSourceTraceInto(raw, cfg, nil, w, nil, m)
	// An empty request may reuse a previous field slice on one worker.
	if len(got.Regions.Fields) == 0 && len(want.Regions.Fields) == 0 {
		want.Regions.Fields = got.Regions.Fields
	}
	if err != nil || !reflect.DeepEqual(want, got) || !slices.Equal(mapped, fields) ||
		len(m.Fields) != len(spans) || w.TraceState().Source || w.TraceState().Wire {
		t.Fatal("source observation changed detection or retained data", err)
	}
	for i, f := range m.Fields {
		if f.Wire != spans[i] || f.Entity.End > m.EntityBytes || f.Entity.End > f.Entity.Start && f.Entity.End-f.Entity.Start != fields[i].Bytes {
			t.Fatal("source coordinates", i, f, fields[i].Bytes)
		}
	}
	decision, selected := got.SelectionInto(nil, m)
	expected := secvec.HTTPDecision{Alert: want.Alert, Review: want.Review, Incomplete: want.Incomplete, Reasons: want.ReviewReasons(),
		Issues: want.Regions.CoverageIssues(), Outcome: want.Outcome, Evidence: want.Evidence, Attribution: want.Attribution,
		Resolution: want.Resolution, Deselected: want.Regions.Deselected, SelectionCapped: want.Regions.SelectionCapped}
	if !reflect.DeepEqual(decision, expected) || len(selected) != len(want.Regions.Fields) {
		t.Fatal("detached decision changed or lost a rank")
	}
	for i, v := range selected {
		f := want.Regions.Fields[i]
		if v.Index != f.Index || v.Position != i+1 || v.Location != f.Location || v.Identifier != f.Identifier ||
			v.Score != f.Rank || !reflect.DeepEqual(v.Vector, f.Vector) || !reflect.DeepEqual(v.Prediction, f.Prediction) {
			t.Fatalf("selection changed at position %d", i+1)
		}
		if uint(v.Index) >= uint(len(m.Fields)) || v.Source != m.Fields[v.Index] {
			t.Fatal("selection lost source", i, v.Index)
		}
	}
	return got, mapped
}
