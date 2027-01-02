package secvec_tests

import (
	"github.com/yaklang/secvec"
	"testing"
)

func TestPayloadReadingBoundaries(t *testing.T) {
	var r *secvec.PayloadReadings
	var m *secvec.PayloadViewRankModel
	for i := 0; i < 2; i++ {
		if a, b, c := r.Selection(); a != 0 || b != 0 || c != 1 {
			t.Fatal("missing identity", a, b, c)
		}
		if m.UsesGrid() {
			t.Fatal("empty model")
		}
		if _, _, ok := m.Margins(new(secvec.PayloadViewVector)); ok {
			t.Fatal("empty margins")
		}
		if _, err := m.RankViews(new(secvec.PVec2x), r); err == nil {
			t.Fatal("empty ranking")
		}
		m = new(secvec.PayloadViewRankModel)
		r = new(secvec.PayloadReadings)
	}
	trained, err := secvec.DecodePayloadViewRankModel(viewSet(viewMember(0, 0)))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := trained.Margins(nil); ok {
		t.Fatal("nil vector")
	}
	if _, err := trained.RankViews(nil, r); err == nil {
		t.Fatal("nil wire")
	}
	if _, err := trained.RankViews(new(secvec.PVec2x), nil); err == nil {
		t.Fatal("nil readings")
	}
	if q, err := trained.RankViews(new(secvec.PVec2x), r); err != nil || q.Available || q.Limited != 1 {
		t.Fatal(q, err)
	}
}
