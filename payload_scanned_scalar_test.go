package secvec

import (
	"math"
	"testing"
)

// HTTP's scalar projection has a different contract. Standalone input still
// needs the full streaming statistics, even for a single short token.
func TestScannedScalarSignals(t *testing.T) {
	e := getRulesEngine()
	w := e.acquireWorkspace()
	defer e.releaseWorkspace(w)
	for _, tc := range []struct {
		raw     string
		decoded int
		want    map[int]float32
	}{
		{"-79485625243883760878", 0, map[int]float32{DimNumericPurity: 1, DimHeadTailDiverge: .1}},
		{"+10523843", 0, map[int]float32{DimHeadTailDiverge: .25}},
		{"-0100000", 0, map[int]float32{DimHeadTailDiverge: .25}},
		{"OSY-Yf1sTedeX9MN", 12, map[int]float32{DimB64JWTLike: .9, SketchDimStart: math.Float32frombits(0x3ddeeaf2), Dim2xSuppressCleanStruct: .95}},
		{"1c2f15Aec1cF34C31b66Dd543F5A10FC", 0, map[int]float32{DimNumericPurity: 17.0 / 128, DimAlphaIdentPurity: .28, DimHashLike: .98, Dim2xSuppressCleanStruct: .95}},
		{"1c2f15Ae-c1cF-34C3-1b66-Dd543F5A10FC", 0, map[int]float32{DimNumericPurity: 17.0 / 144, DimHashLike: 1, Dim2xSuppressCleanStruct: .95}},
		{"part--", 0, map[int]float32{DimCommentNullSignal: .55}},
		{"07", 0, map[int]float32{DimNumericPurity: 1, DimHeadTailDiverge: 0, Dim2xSuppressCleanStruct: 0}},
	} {
		s := payloadStreamUsing([]byte(tc.raw), w)
		if !s.next() || s.offset != len(tc.raw) || w.sc.Stats.BytesTotal != len(tc.raw) || w.sc.Stats.B64Len != tc.decoded || s.pre != (payloadCues{}) {
			t.Fatalf("%q: bytes=%d offset=%d b64=%d cues=%+v err=%v", tc.raw, w.sc.Stats.BytesTotal, s.offset, w.sc.Stats.B64Len, s.pre, s.err)
		}
		for d, want := range tc.want {
			if got := s.vector[d]; math.Float32bits(got) != math.Float32bits(want) {
				t.Errorf("%q dim %d = %g, want %g", tc.raw, d, got, want)
			}
		}
		if s.next() || s.err != nil {
			t.Fatal(tc.raw, "extra segment or error", s.err)
		}
		s.close()
	}
}
