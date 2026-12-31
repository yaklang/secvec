package secvec

import (
	"math"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
)

// HTTP's scalar projection has a different contract. Standalone input still
// needs the full streaming statistics, even for a single short token.
func TestScannedScalarSignals(t *testing.T) {
	var session FieldSession
	var interval PayloadIntervalCheck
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
		// Test the complete interval submitted by the scan. The standalone
		// model row is also checked separately against its retained facts.
		var row PVec2x
		s := captureContractInterval(t, &session, []byte(tc.raw), func(a ragel.FlowActions) {
			var missing projector.Requirement
			row, missing = interval.Project(a, len(tc.raw), false)
			if missing != 0 {
				t.Fatalf("%q: unavailable interval facts %#x", tc.raw, missing)
			}
		})
		before := payloadSignals(&row)
		if s.field.Facts.RawEnd != len(tc.raw) || s.stats.BytesTotal != len(tc.raw) || s.stats.B64Len != tc.decoded || before != (payloadCues{}) {
			t.Fatalf("%q: bytes=%d offset=%d b64=%d cues=%+v", tc.raw, s.stats.BytesTotal, s.field.Facts.RawEnd, s.stats.B64Len, before)
		}
		for d, want := range tc.want {
			if got := row[d]; math.Float32bits(got) != math.Float32bits(want) {
				t.Errorf("%q dim %d = %g, want %g", tc.raw, d, got, want)
			}
		}

	}
}
