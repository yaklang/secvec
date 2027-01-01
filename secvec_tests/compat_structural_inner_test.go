package secvec_tests

import (
	"math"

	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func checkInnerProjection(t testing.TB, p *secvec.StructureProjection) {
	t.Helper()
	x := &p.Inner
	if !x.Tracks[x.Primary].Present || !p.Tracks[x.Primary].Present || x.Retained > ragel.MaxInnerEvidence || uint16(x.Retained) > x.Tracks[x.Primary].Matched {
		t.Fatal("invalid inner track", x.Primary)
	}
	for i, v := range x.Tracks {
		if v.Present != p.Tracks[i].Present || v.Matched+v.Partial > v.Regions || v.Unsupported > v.Partial || v.Languages&v.Alternatives != 0 {
			t.Fatal("inner coverage", i)
		}
	}
	for _, e := range x.Evidence[:x.Retained] {
		if e.Span.From >= e.Span.To || e.Span.To > p.Tracks[x.Primary].Processed ||
			e.RawFrom > e.RawTo || uint64(e.RawTo) > p.Tracks[secvec.StructureRaw].Bytes || e.RawFrom == e.RawTo && e.RawTo != 0 {
			t.Fatal("invalid evidence range", e)
		}
	}
	for i, v := range x.Vector {
		if v < 0 || v > 1 || math.IsNaN(float64(v)) {
			t.Fatal("invalid inner coordinate", i, v)
		}
	}
}
