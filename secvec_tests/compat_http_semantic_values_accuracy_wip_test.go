//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"fmt"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"math"
	"testing"
)

func TestHTTPValueReadings(t *testing.T) {
	d, cfg, model, _ := valueObserverFixture(t, 103)
	var w secvec.HTTPSemanticWorkspace
	defer w.Close()
	raw := []byte(observedRequest)
	var seen map[int]bool
	var pairs, failed, shared, lastPrimary, extras int
	var duplicates []int
	visit := func(v secvec.HTTPSemanticValue) error {
		a := v.Wire
		if a.Start < 0 || a.End <= a.Start || a.End > len(raw) {
			t.Fatalf("unmapped wire at %d: %+v", v.Index, a)
		}
		text := raw[a.Start:a.End]
		if seen[v.Index] || v.Modes&1 == 0 || v.Terminal&^v.Modes != 0 || v.Terminal&1 != 0 ||
			v.Declared != ragel.FieldPercent || v.Hypothesis != (v.Location == secvec.LocCookie) {
			t.Fatalf("invalid modes or repeated field at %d", v.Index)
		}
		seen[v.Index] = true
		if v.Rank > 0 {
			field, retained := w.FieldObservation(v.Rank)
			if extras != 0 || v.Rank <= lastPrimary || v.ReserveRank != 0 || !retained || field.Index != v.Index {
				t.Fatal("primary order", v.Index)
			}
			lastPrimary = v.Rank
		} else {
			extras++
			if v.Rank != 0 || v.ReserveRank != extras {
				t.Fatal("reserve order", v.Index)
			}
		}
		if v.Offset != 0 {
			if v.Offset != len("selection=") || a.Start < v.Offset || string(raw[a.Start-v.Offset:a.Start]) != "selection=" {
				t.Fatal("wrong suffix", v.Index)
			}
			pairs++
		}
		switch string(text) {
		case "%xz":
			if !v.Hypothesis || v.ErrorAt != 0 || v.Modes != 1 || v.Shared != 0 || v.Terminal != 0 {
				t.Fatal("invalid raw-only observation", v.Index)
			}
			failed++
		case "same%20thing":
			duplicates = append(duplicates, a.Start)
		case "red+green":
			if v.Shared != 1<<v.Declared {
				t.Fatal("unchanged Cookie did not share its raw reading")
			}
			shared++
		}
		if v.Location == secvec.LocQuery || v.Container == "form" {
			text = bytes.ReplaceAll(text, []byte("+"), []byte(" "))
		}
		o := secvec.PayloadInterpretationOptions()
		o.Field, o.FieldGrams, o.FieldProfile = v.Declared, true, true
		ref, err := ragel.NewSyntaxState(o, nil)
		if err != nil {
			t.Fatal(err)
		}
		ref.Push(text)
		ref.Finish()
		for i, r := range v.Readings {
			if v.Modes&(1<<i) == 0 {
				if r != (secvec.HTTPSemanticReading{}) {
					t.Fatalf("stale reading at %d mode %d", v.Index, i)
				}
				continue
			}
			view, ok := ref.FieldView(ragel.FieldEncoding(i))
			p, projected := secvec.ProjectInterpretation(view)
			if !ok || !projected || !p.Complete() || r.Vector == nil || *r.Vector != p.Vector ||
				r.Grams == nil || *r.Grams != *view.Grams || r.Bytes != view.Profile.Bytes ||
				r.Changes != p.Changes || r.Languages != view.Summary.Languages {
				t.Fatalf("reading mismatch at %d mode %d", v.Index, i)
			}
			if i > 0 && ((v.Shared&(1<<i) != 0) != (r.Vector == v.Readings[0].Vector) ||
				(r.Vector == v.Readings[0].Vector) != (r.Grams == v.Readings[0].Grams)) {
				t.Fatalf("unexpected alias at %d mode %d", v.Index, i)
			}
		}
		return nil
	}
	if err := w.SetValueObserver(secvec.HTTPSemanticValueOptions{Reserve: math.MaxInt, KeepRawCookies: true, Visit: visit}); err != nil {
		t.Fatal(err)
	}
	for _, k := range []int{1, 32, 2} {
		seen = make(map[int]bool)
		pairs, failed, shared, lastPrimary, extras = 0, 0, 0, 0, 0
		duplicates = nil
		cfg.Selection = ragel.RegionSelection{MaxK: k}
		if _, _, err := d.DetectSemanticResultInto(raw, cfg, nil, &w, secvec.HTTPInputComplete, model); err != nil {
			t.Fatal(err)
		}
		if len(seen) != 9 || pairs != 3 || failed != 1 || shared != 1 || len(duplicates) != 2 || duplicates[0] >= duplicates[1] {
			t.Fatal("incomplete or reordered values", k, seen, pairs, failed, shared, duplicates)
		}
	}
}

func TestHTTPSemanticValueNoWire(t *testing.T) {
	d, cfg, m, _ := valueObserverFixture(t, 87)
	var w secvec.HTTPSemanticWorkspace
	defer w.Close()
	const header = "POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n"
	const body = "selection=red%20blue"
	gz := append([]byte(header+"Content-Encoding: gzip\r\n\r\n"), gzipBytesHelper(t, []byte(body))...)
	split := fmt.Sprintf("%sTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n1\r\ne\r\n0\r\n\r\n", header, len(body)-1, body[:len(body)-1])
	seen := 0
	if err := w.SetValueObserver(secvec.HTTPSemanticValueOptions{Reserve: 1, Visit: func(v secvec.HTTPSemanticValue) error {
		if v.Location == secvec.LocBody {
			if v.Wire != (secvec.HTTPFieldSpan{}) || v.Offset != len("selection=") || v.Readings[0].Bytes != uint32(len("red%20blue")) {
				t.Fatal("invented a contiguous wire mapping", v.Wire, v.Offset)
			}
			seen++
		}
		return nil
	}}); err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{gz, []byte(split)} {
		if _, _, err := d.DetectSemanticResultInto(raw, cfg, nil, &w, secvec.HTTPInputComplete, m); err != nil {
			t.Fatal(err)
		}
	}
	if seen != 2 {
		t.Fatal("missing entity observations", seen)
	}
}
