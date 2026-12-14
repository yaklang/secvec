//go:build minirehs_regions && secvec_training

package secvec

import (
	"errors"
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestSemanticObservationParity(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Selection = ragel.RegionSelection{MaxK: 32}
	teacher := semanticTeacher(t)
	rank, err := DecodeHTTPSemanticRankModel(semanticHTTPBundle(teacher, semanticHTTPMember(140, 0, 0)), teacher)
	if err != nil {
		t.Fatal(err)
	}
	var w HTTPSemanticWorkspace
	defer w.Close()
	raw := []byte("GET /?v=blue%20sky&k=7 HTTP/1.1\r\nHost: test.invalid\r\nCookie: note=blue%20sky; c=20%\r\n\r\n")
	for _, state := range []HTTPInputState{HTTPInputComplete, HTTPInputUnknown, HTTPInputPartial} {
		if _, _, err := d.ObserveSemanticInto(raw, cfg, nil, &w, state, teacher, nil); err == nil {
			t.Fatal("missing visitor")
		}
		stop := errors.New("stop")
		_, _, err := d.ObserveSemanticInto(raw, cfg, nil, &w, state, teacher, func(HTTPSemanticObservation) error { return stop })
		if !errors.Is(err, stop) {
			t.Fatal("visitor error", err)
		}
		type value struct {
			rank, index int
			x           [HTTPSemanticWidth]float32
		}
		var rows []value
		seen := map[ParamLocation]HTTPFieldSpan{}
		visit := func(v HTTPSemanticObservation) error {
			if len(v.Vector) != HTTPSemanticWidth || cap(v.Vector) != len(v.Vector) || v.Rank <= 0 || v.Index < 0 {
				t.Fatal(v.Index, v.Rank)
			}
			if string(raw[v.Wire.Start:v.Wire.End]) == "blue%20sky" {
				seen[v.Location] = v.Wire
			}
			rows = append(rows, value{v.Rank, v.Index, [HTTPSemanticWidth]float32(v.Vector)})
			return nil
		}
		r, q, err := d.ObserveSemanticInto(raw, cfg, nil, &w, state, teacher, visit)
		if err != nil || len(rows) != q.Scored || q.Best.Available || q.Bound.Available || q.Unavailable == 0 {
			t.Fatal(err, q)
		}
		if seen[LocCookie].End == 0 || seen[LocQuery].End == 0 || seen[LocCookie] == seen[LocQuery] {
			t.Fatal("repeated value", seen)
		}
		want, b, err := d.DetectSemanticResultInto(raw, cfg, nil, &w, state, rank)
		if err != nil || !reflect.DeepEqual(r, want) || !b.Best.Available {
			t.Fatal("result", err)
		}
		b.Best, b.Bound = HTTPSemanticField{}, HTTPSemanticField{}
		if b != q {
			t.Fatal("counts", b, q)
		}
		ranks := w.work.top.Finish()
		for _, v := range rows {
			s := w.state.slots[ranks[v.rank-1].Slot]
			if w.work.out[v.rank-1].Index != v.index || !s.available || v.x != [HTTPSemanticWidth]float32(s.vector[:]) {
				t.Fatal("feature or ordering mismatch", v.rank)
			}
		}
	}
}
