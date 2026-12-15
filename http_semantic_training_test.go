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
	// A peer split requires the entire projection. Poison the spare
	// coordinates between export and inference to rule out stale data.
	rank, err := DecodeHTTPSemanticRankModel(semanticHTTPBundle(teacher, semanticHTTPMember(392, 0, 0)), teacher)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := DecodeHTTPSemanticRankModel(semanticHTTPBundle(teacher, semanticHTTPMember(87, 0, 0)), teacher)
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
		_, weak, err := d.DetectSemanticResultInto(raw, cfg, nil, &w, state, wire)
		if err != nil || !weak.Best.Available {
			t.Fatal("wire inference", err)
		}
		r, q, err := d.ObserveSemanticInto(raw, cfg, nil, &w, state, teacher, visit)
		if err != nil || len(rows) != q.Scored || q.Best.Available || q.Bound.Available || q.Unavailable == 0 {
			t.Fatal(err, q)
		}
		if seen[LocCookie].End == 0 || seen[LocQuery].End == 0 || seen[LocCookie] == seen[LocQuery] {
			t.Fatal("repeated value", seen)
		}
		for _, slot := range w.state.slots {
			for i := range slot.vector[:HTTPSemanticWidth] {
				slot.vector[i] = -101
			}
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

func TestHTTPSemanticValueExport(t *testing.T) {
	d, cfg, rank := valueObserverFixture(t, 358)
	cfg.Selection = ragel.RegionSelection{MaxK: 4}
	raw := []byte(observedRequest)
	var w HTTPSemanticWorkspace
	defer w.Close()
	type row struct {
		index, rank int
		vector      [HTTPSemanticWidth]float32
	}
	var rows []row
	export := func(v HTTPSemanticObservation) error {
		rows = append(rows, row{v.Index, v.Rank, [HTTPSemanticWidth]float32(v.Vector)})
		return nil
	}
	run := func(visit func(HTTPSemanticObservation) error) (DetectionResult, HTTPSemanticRanking, error) {
		return d.ObserveSemanticInto(raw, cfg, nil, &w, HTTPInputComplete, rank.payload, visit)
	}
	want, orig, err := run(export)
	if err != nil || len(rows) == 0 || orig.Scored != len(rows) {
		t.Fatal("invalid control", err, orig)
	}
	ref := rows
	rows = nil
	stop := errors.New("stop on extra")
	extra := 0
	if err := w.SetValueObserver(HTTPSemanticValueOptions{Reserve: 2, KeepRawCookies: true, Visit: func(v HTTPSemanticValue) error {
		if len(rows) != len(ref) {
			t.Fatal("values emitted before primary export")
		}
		if v.ReserveRank > 0 {
			extra++
			return stop
		}
		return nil
	}}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := run(func(HTTPSemanticObservation) error { return stop }); !errors.Is(err, stop) || extra != 0 {
		t.Fatal("ignored primary error")
	}
	got, q, err := run(export)
	if !errors.Is(err, stop) || extra != 1 || !reflect.DeepEqual(ref, rows) || !reflect.DeepEqual(want, got) || orig != q {
		t.Fatal("primary export changed", err, q)
	}
}
