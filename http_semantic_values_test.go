//go:build minirehs_regions

package secvec

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func valueObserverFixture(t testing.TB, feature uint16) (*HTTPDetector, HTTPMultiConfig, *HTTPSemanticRankModel) {
	t.Helper()
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	teacher := semanticTeacher(t)
	m, err := DecodeHTTPSemanticRankModel(semanticHTTPBundle(teacher, semanticHTTPMember(feature, 0, 0)), teacher)
	if err != nil {
		t.Fatal(err)
	}
	return d, cfg, m
}

const observedRequest = "POST /?selection=blue%20sky+today&k=same%20thing&k=same%20thing&bad=%xz HTTP/1.1\r\n" +
	"Cookie: selection=red+green; k=%xz; pref=blue%20sky; q=bird%25; n=7\r\n" +
	"Content-Type: application/x-www-form-urlencoded\r\n\r\n" +
	"selection=snow+and%20ice&note=%2520sun+moon"

func TestHTTPValueReadings(t *testing.T) {
	d, cfg, model := valueObserverFixture(t, 103)
	var w HTTPSemanticWorkspace
	defer w.Close()
	raw := []byte(observedRequest)
	var seen map[int]bool
	var pairs, failed, shared, lastPrimary, extras int
	var duplicates []int
	visit := func(v HTTPSemanticValue) error {
		a := v.Wire
		if a.Start < 0 || a.End <= a.Start || a.End > len(raw) {
			t.Fatalf("unmapped wire at %d: %+v", v.Index, a)
		}
		text := raw[a.Start:a.End]
		if seen[v.Index] || v.Modes&1 == 0 || v.Terminal&^v.Modes != 0 || v.Terminal&1 != 0 ||
			v.Declared != ragel.FieldPercent || v.Hypothesis != (v.Location == LocCookie) {
			t.Fatalf("invalid modes or repeated field at %d", v.Index)
		}
		seen[v.Index] = true
		if v.Rank > 0 {
			if extras != 0 || v.Rank <= lastPrimary || v.ReserveRank != 0 || w.work.out[v.Rank-1].Index != v.Index {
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
		if v.Location == LocQuery || v.Container == "form" {
			text = bytes.ReplaceAll(text, []byte("+"), []byte(" "))
		}
		o := PayloadInterpretationOptions()
		o.Field, o.FieldGrams, o.FieldProfile = v.Declared, true, true
		ref, err := ragel.NewSyntaxState(o, nil)
		if err != nil {
			t.Fatal(err)
		}
		ref.Push(text)
		ref.Finish()
		for i, r := range v.Readings {
			if v.Modes&(1<<i) == 0 {
				if r != (HTTPSemanticReading{}) {
					t.Fatalf("stale reading at %d mode %d", v.Index, i)
				}
				continue
			}
			view, ok := ref.FieldView(ragel.FieldEncoding(i))
			p, projected := ProjectInterpretation(view)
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
	if err := w.SetValueObserver(HTTPSemanticValueOptions{Reserve: math.MaxInt, KeepRawCookies: true, Visit: visit}); err != nil {
		t.Fatal(err)
	}
	for _, k := range []int{1, 32, 2} {
		seen = make(map[int]bool)
		pairs, failed, shared, lastPrimary, extras = 0, 0, 0, 0, 0
		duplicates = nil
		cfg.Selection = ragel.RegionSelection{MaxK: k}
		if _, _, err := d.DetectSemanticResultInto(raw, cfg, nil, &w, HTTPInputComplete, model); err != nil {
			t.Fatal(err)
		}
		if len(seen) != 9 || pairs != 3 || failed != 1 || shared != 1 || len(duplicates) != 2 || duplicates[0] >= duplicates[1] {
			t.Fatal("incomplete or reordered values", k, seen, pairs, failed, shared, duplicates)
		}
	}
}

func TestHTTPSemanticValueParity(t *testing.T) {
	d, cfg, m := valueObserverFixture(t, 358)
	var plain, watch HTTPSemanticWorkspace
	defer plain.Close()
	defer watch.Close()
	controls := []string{observedRequest,
		"GET /?red%20name=x&items%5B0%5D=blue%20sky&%3Cspan%3E=lit HTTP/1.1\r\nCookie: a%2Bb=green+yellow; d=80%\r\n\r\n",
		"POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n" + `{"a\u0020b":"red","nest":{"k":"hello world"},"colors":[true,false,null]}`,
		"GET /?word=YWJjZA%3D%3D&b=red+blue%20sky&k=other+word HTTP/1.1\r\n\r\n",
		"POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n" + `{"a":"hello &amp; world","b":"YWJjZA==","c":"a+b%20c","d":"a\\b"}`,
		"POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nname=some+words&abc=YWJjZA==&item=%2520",
		"GET /?" + strings.Repeat("note=sky%20blue&", 22) + "q=rain%2520snow HTTP/1.1\r\n\r\n",
		"POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"city\":\"New\\u0020York\",\"n\":7}",
		"GET /?n=3 HTTP/1.1\r\n\r\n", "", observedRequest}
	for _, j := range []uint16{358, 87, 102, 137, 161, 103} {
		model, err := DecodeHTTPSemanticRankModel(semanticHTTPBundle(m.payload, semanticHTTPMember(j, 0, 0)), m.payload)
		if err != nil {
			t.Fatal(err)
		}
		for _, selection := range []ragel.RegionSelection{{MaxK: 1}, {MinK: 2, MaxK: 7, ExpandAt: .45}, {}} {
			cfg.Selection = selection
			for _, limit := range []int{0, 4, 1} {
				var scored, extra int
				err := watch.SetValueObserver(HTTPSemanticValueOptions{Reserve: limit, Visit: func(v HTTPSemanticValue) error {
					if v.ErrorAt >= 0 {
						t.Fatal("unexpected failed hypothesis")
					}
					if v.Rank > 0 && v.Offset == 0 {
						scored++
					}
					if v.ReserveRank > 0 {
						extra++
					}
					return nil
				}})
				if err != nil {
					t.Fatal(err)
				}
				for i, raw := range controls {
					input := HTTPInputComplete
					if i == 0 {
						input = HTTPInputPartial
					}
					scored, extra = 0, 0
					want, orig, refErr := d.DetectSemanticResultInto([]byte(raw), cfg, nil, &plain, input, model)
					got, q, err := d.DetectSemanticResultInto([]byte(raw), cfg, nil, &watch, input, model)
					if (err != nil) != (refErr != nil) || !reflect.DeepEqual(got, want) || orig != q ||
						scored != q.Scored || extra > limit || err == nil && (!reflect.DeepEqual(watch.work.out, plain.work.out) ||
						!reflect.DeepEqual(watch.work.resultSpans, plain.work.resultSpans)) {
						t.Fatalf("changed output or stale reading feature=%d selection=%+v limit=%d case=%d", j, selection, limit, i)
					}
				}
			}
		}
	}
}

func TestHTTPSemanticValueOptions(t *testing.T) {
	d, cfg, model := valueObserverFixture(t, 87)
	var w HTTPSemanticWorkspace
	defer w.Close()
	if (*HTTPSemanticWorkspace)(nil).SetValueObserver(HTTPSemanticValueOptions{}) == nil ||
		w.work.SetStructureOptions(HTTPStructureOptions{Mode: HTTPStructureAll, Track: ragel.SyntaxOptions{SuffixStart: 1}}) == nil {
		t.Fatal("unexpected observer or suffix accepted")
	}
	raw := []byte(observedRequest)
	want, ref, err := d.DetectSemanticResultInto(raw, cfg, nil, &w, HTTPInputComplete, model)
	if err != nil {
		t.Fatal(err)
	}
	stop := errors.New("stop")
	visits := 0
	visit := func(HTTPSemanticValue) error { visits++; return stop }
	if err := w.SetValueObserver(HTTPSemanticValueOptions{Visit: visit, Reserve: 4}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []HTTPSemanticValueOptions{{Reserve: -1, Visit: visit}, {Reserve: 1}, {KeepRawCookies: true}} {
		if w.SetValueObserver(bad) == nil {
			t.Fatal("bad options accepted")
		}
	}
	got, q, err := d.DetectSemanticResultInto(raw, cfg, nil, &w, HTTPInputComplete, model)
	if !errors.Is(err, stop) || visits != 1 || !reflect.DeepEqual(want, got) || ref != q || w.state.projection != httpProjectionWire {
		t.Fatal("visitor error changed scoring", err, visits)
	}
	if err := w.SetValueObserver(HTTPSemanticValueOptions{}); err != nil {
		t.Fatal(err)
	}
	got, q, err = d.DetectSemanticResultInto(raw, cfg, nil, &w, HTTPInputComplete, model)
	if err != nil || visits != 1 || !reflect.DeepEqual(want, got) || ref != q || w.state.values != nil || w.work.structure.options.Track.FieldGrams {
		t.Fatal("observer was not fully disabled")
	}
}

func TestHTTPSemanticValueNoWire(t *testing.T) {
	d, cfg, m := valueObserverFixture(t, 87)
	var w HTTPSemanticWorkspace
	defer w.Close()
	const header = "POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n"
	const body = "selection=red%20blue"
	gz := append([]byte(header+"Content-Encoding: gzip\r\n\r\n"), gzipBytesHelper(t, []byte(body))...)
	split := fmt.Sprintf("%sTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n1\r\ne\r\n0\r\n\r\n", header, len(body)-1, body[:len(body)-1])
	seen := 0
	if err := w.SetValueObserver(HTTPSemanticValueOptions{Reserve: 1, Visit: func(v HTTPSemanticValue) error {
		if v.Location == LocBody {
			if v.Wire != (HTTPFieldSpan{}) || v.Offset != len("selection=") || v.Readings[0].Bytes != uint32(len("red%20blue")) {
				t.Fatal("invented a contiguous wire mapping", v.Wire, v.Offset)
			}
			seen++
		}
		return nil
	}}); err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{gz, []byte(split)} {
		if _, _, err := d.DetectSemanticResultInto(raw, cfg, nil, &w, HTTPInputComplete, m); err != nil {
			t.Fatal(err)
		}
	}
	if seen != 2 {
		t.Fatal("missing entity observations", seen)
	}
}
