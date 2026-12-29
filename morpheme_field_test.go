//go:build minirehs_regions

package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestMorphemeRootNeedsOriginalBehavior(t *testing.T) {
	w := new(HTTPRegionWorkspace)
	w.views.fields = make([]httpFieldMeta, 2)
	w.views.fields[1].island = fieldIsland{end: 13, decoded: true}
	var r HTTPDetection
	r.Alert = true
	r.Attribution = HTTPAttribution{Source: HTTPAlertBehavior, Index: 1, Location: LocQuery}
	r.Evidence = HTTPBehaviorEvidence{Kind: HTTPBehaviorActiveMarkup, Track: ragel.TrackDecoded, Index: 1, Location: LocQuery}
	if f := w.attributedIsland(&r).family(); f != "" {
		t.Fatalf("coordinates alone must not return a family %q", f)
	}
	initial := DetectionResult{Alert: true, Family: ClassXSS}
	initial.Coverage.Complete, initial.Coverage.InputBytes = true, 50
	span := HTTPFieldSpan{Start: 10, End: 26}
	out := initial
	w.refineIsland(&out, &r, span)
	if !out.Evidence.Localized || out.Evidence.Start != 10 || out.Evidence.End != 23 || !out.Evidence.Decoded {
		t.Fatalf("root span %+v", out.Evidence)
	}

	for _, alter := range []func(*HTTPDetection, *DetectionResult, *HTTPFieldSpan){
		func(r *HTTPDetection, _ *DetectionResult, _ *HTTPFieldSpan) { r.Attribution.Source = HTTPAlertMorpheme },
		func(r *HTTPDetection, _ *DetectionResult, _ *HTTPFieldSpan) { r.Attribution.Index = 0 },
		func(r *HTTPDetection, _ *DetectionResult, _ *HTTPFieldSpan) { r.Evidence.Index = 0 },
		func(r *HTTPDetection, _ *DetectionResult, _ *HTTPFieldSpan) { r.Evidence.Location = LocBody },
		func(r *HTTPDetection, _ *DetectionResult, _ *HTTPFieldSpan) { r.Evidence.Track = ragel.TrackRaw },
		func(r *HTTPDetection, _ *DetectionResult, _ *HTTPFieldSpan) { r.Evidence.Kind = HTTPBehaviorSQL },
		func(r *HTTPDetection, _ *DetectionResult, _ *HTTPFieldSpan) { r.Incomplete = true },
		func(_ *HTTPDetection, o *DetectionResult, _ *HTTPFieldSpan) { o.Family = ClassSQLi },
		func(_ *HTTPDetection, o *DetectionResult, _ *HTTPFieldSpan) { o.Family = "" },
		func(_ *HTTPDetection, o *DetectionResult, _ *HTTPFieldSpan) { o.Coverage.Complete = false },
		func(_ *HTTPDetection, o *DetectionResult, _ *HTTPFieldSpan) { o.Evidence.Localized = true },
		func(_ *HTTPDetection, _ *DetectionResult, s *HTTPFieldSpan) { s.End = 22 },
	} {
		h, got, s := r, initial, span
		alter(&h, &got, &s)
		before := got
		w.refineIsland(&got, &h, s)
		if got.Family != before.Family || got.Evidence.Start != before.Evidence.Start ||
			got.Evidence.End != before.Evidence.End || got.Evidence.Localized != before.Evidence.Localized ||
			got.Evidence.Decoded != before.Evidence.Decoded {
			t.Fatalf("replaced unrelated evidence %+v", got.Evidence)
		}
	}
}

func TestMorphemeLiteralPercentAdmission(t *testing.T) {
	const marks = 1<<'%' | 1<<'(' | 1<<')' | 1<<',' | 1<<'\'' | 1<<'-'
	var st ragel.StreamStats
	st.RawTrim.FirstByte, st.RawTrim.LastByte = '2', '-'
	st.RawByteMask[0] = marks
	m := httpFieldMeta{container: httpForm, layers: 1, residual: true}
	f := httpParamRef{loc: LocBody}
	if !literalPercentCandidate(f, &m, &st) {
		t.Fatal("missing declared candidate")
	}
	// A single, flat application can own its percentage. Nested data
	// cannot be a complete member of this production on either track.
	st.RawMaxBracketNest = 2
	if literalPercentCandidate(f, &m, &st) {
		t.Fatal("nested record admitted as a scalar call")
	}
	st.RawMaxBracketNest = 1
	m.invalidEscapes = 1
	if literalPercentCandidate(f, &m, &st) {
		t.Fatal("malformed form")
	}
	m.invalidEscapes = 0
	m.layers = 2
	if literalPercentCandidate(f, &m, &st) {
		t.Fatal("nested transport")
	}
	m.layers = 1
	st.HasDecoded = true
	st.NormTrim = st.RawTrim
	st.RawTrim.FirstByte = 'D'
	st.NormByteMask[0] = marks &^ (1 << ',')
	if literalPercentCandidate(f, &m, &st) {
		t.Fatal("combined different tracks")
	}
	st.NormByteMask[0] = marks | 1<<'\n'
	if literalPercentCandidate(f, &m, &st) {
		t.Fatal("multiple lines")
	}
	st.NormByteMask[0] = marks
	if !literalPercentCandidate(f, &m, &st) {
		t.Fatal("missing complete decoded track")
	}
}
