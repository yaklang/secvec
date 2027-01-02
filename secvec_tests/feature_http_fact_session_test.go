//go:build minirehs_regions

package secvec_tests

import (
	"math"
	"strings"
	"testing"

	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
)

// Both the public dissection API and the detector borrow the field facts.
// Borrowing a result must not discard the original half-open offsets.
func TestHTTPBorrowedFieldSpans(t *testing.T) {
	req := []byte("GET /shop?color=blue HTTP/1.1\r\nHost: store.example\r\nCookie: theme=light\r\n\r\n")
	reply := []byte("HTTP/1.1 201 Created\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nOK")
	var w sv.FlowWorkspace
	check := func(d *sv.FlowDissection) {
		t.Helper()
		if d.RawPath != "/shop" || d.Host != "store.example" || d.StatusCode != 201 || d.RespContentType != "text/plain" {
			t.Fatalf("lost spans: path %d, host %d, status %d, media %d", len(d.RawPath), len(d.Host), d.StatusCode, len(d.RespContentType))
		}
		var q, c bool
		for _, p := range d.Params {
			q = q || p.Location == sv.LocQuery && p.Name == "color" && p.Value == "blue"
			c = c || p.Location == sv.LocCookie && p.Name == "theme" && p.Value == "light"
		}
		if !q || !c {
			t.Fatalf("missing field with committed name and value, query=%v cookie=%v", q, c)
		}
	}
	owned := sv.DissectHTTP(req, reply, sv.FlowMeta{})
	check(&owned)
	for i := 0; i < 2; i++ {
		check(sv.DissectHTTPInto(req, reply, &w))
		sv.DissectHTTPInto([]byte("GET / HTTP/1.0\r\n\r\n"), nil, &w)
	}
}

// The observer requests extra facts, never a different mathematical value.
func TestCookieFactActionsParity(t *testing.T) {
	var s sv.FieldSession
	for _, tc := range []string{"light", "alpha%20beta", "blue%2Fgreen", "%7B%22mode%22%3A%22normal%22%7D", "high+contrast", "hello%3Dworld", "a-b.c", "spring-2026", strings.Repeat("abcdefgh", 16), strings.Repeat("0123456789", 9) + "-item", "medium%7Cregular%7Cwide", "QWERTYuiop-test_42", "tiny=a=b", "ab/34/c", strings.Repeat("zz-22-yy", 13), "dark:small=1&large=32", "mon,day", "x~x~z", "light/colour=sand"} {
		req := []byte("GET / HTTP/1.1\r\nHost: store.example\r\nCookie: ui=" + tc + "\r\n\r\n")
		var want sv.PVec2x
		for pass := 0; pass < 4; pass++ {
			var got sv.FieldResult
			var count int
			if err := s.ResetHTTP(plans.FlowRequest, 0, func(r sv.FieldResult) {
				if r.Identity.Part == plans.FlowCookieValue {
					got = r
					count++
				}
			}); err != nil {
				t.Fatal(err)
			}
			if pass == 0 {
				if err := s.ObserveActions(func(sv.FieldActionFacts) {}); err != nil {
					t.Fatal(err)
				}
			}
			split := 0
			if pass == 3 {
				split = len(req) - 6
			}
			if split > 0 {
				if n, err := s.Feed(req[:split], false); err != nil || n != split {
					t.Fatal("prefix", n, err)
				}
			}
			if n, err := s.Feed(req[split:], true); err != nil || n != len(req)-split {
				t.Fatal("suffix", n, err)
			}
			v, ok := got.Vector()
			if !ok || count != 1 || got.Facts.RawEnd-got.Facts.RawStart != len(tc) {
				t.Fatalf("n=%d pass=%d count=%d valid=%v state=%d", len(tc), pass, count, ok, got.State)
			}
			if got.State == sv.FieldReady {
				for k := 0; k < 88; k++ {
					if k >= 60 && k < 64 {
						continue
					}
					if !got.Projection.Has(k) {
						t.Errorf("n=%d pass=%d ready with unknown dimension %d", len(tc), pass, k)
						break
					}
				}
			}
			if pass == 0 {
				want = v
				continue
			}
			for dim := range v {
				if math.Float32bits(v[dim]) != math.Float32bits(want[dim]) {
					t.Errorf("n=%d pass=%d first changed dimension %d", len(tc), pass, dim)
					break
				}
			}
		}
	}
}

// A feature observer may collect more evidence, but it must not change the
// field vector, including fields which otherwise have no lexical triggers.
func TestFullHTTPActionObserverEquivalence(t *testing.T) {
	const headers = "Host: store.example\r\nConnection: keep-alive\r\nAccept: application/json\r\nAccept-Language: en-US,en;q=0.8\r\nContent-Type: text/plain\r\nCookie: view=small; options=a/b=c; zones=uk|us|hk; items=[]\r\n"
	var s sv.FieldSession
	type sample struct {
		part       int
		state      sv.FieldState
		start, end int
		vector     sv.PVec2x
		ok         bool
	}
	for _, path := range []string{"/", "/library/hello/world", "/theme-2?size=22&name=styles/wide", "/docs/view?ratio=4:3"} {
		raw := []byte("GET " + path + " HTTP/1.1\r\n" + headers + "\r\n")
		var ref []sample
		for i := 0; i < 3; i++ {
			j := 0
			err := s.ResetHTTP(plans.FlowRequest, 11, func(r sv.FieldResult) {
				v, ok := r.Vector()
				x := sample{int(r.Identity.Part), r.State, r.Facts.RawStart, r.Facts.RawEnd, v, ok}
				if i == 0 {
					ref = append(ref, x)
				} else if j >= len(ref) || ref[j].part != x.part || ref[j].start != x.start || ref[j].end != x.end || ref[j].ok != x.ok || ref[j].state != x.state {
					t.Fatalf("pass %d field %d identity or availability changed", i, j)
				} else if ok {
					for d, b := range v {
						if math.Float32bits(b) != math.Float32bits(ref[j].vector[d]) {
							t.Errorf("pass %d part %d field %d dim %d", i, x.part, j, d)
							break
						}
					}
					if r.State == sv.FieldReady && (!r.Projection.Complete() || !r.Projection.Has(59) || !r.Projection.Has(87)) {
						t.Errorf("part %d promoted without complete measurements", x.part)
					}
				}
				j++
			})
			if err != nil {
				t.Fatal(err)
			}
			if i == 0 {
				if err = s.ObserveActions(func(sv.FieldActionFacts) {}); err != nil {
					t.Fatal(err)
				}
			}
			if n, err := s.Feed(raw, true); err != nil || n != len(raw) || j != len(ref) || j < 8 {
				t.Fatalf("feed n=%d err=%v fields=%d", n, err, j)
			}
		}
	}
}

// Observe the selected cookie in the production detector as well as the
// public fact session. The suffix of a ranked vector is message-specific.
func TestDetectIntoCookieFieldPrefix(t *testing.T) {
	d, err := sv.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := sv.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Selection.MaxK = 16
	cfg.Selection.MinK = 8
	var w sv.HTTPRegionWorkspace
	defer w.Close()
	var s sv.FieldSession
	for _, value := range []string{"region%3Dwest%26size%3D42", "russet%2Famber%2Bblue", "panel=medium", "room-12/level-3", "theme|light|compact", "region%3Dwest%26size%3D42"} {
		req := []byte("GET /docs HTTP/1.1\r\nHost: store.example\r\nCookie: options=" + value + "\r\n\r\n")
		var want sv.PVec2x
		count := 0
		err := s.ResetHTTP(plans.FlowRequest, 0, func(r sv.FieldResult) {
			if r.Identity.Part != plans.FlowCookieValue {
				return
			}
			v, ok := r.Vector()
			if !ok || r.Facts.RawEnd-r.Facts.RawStart != len(value) {
				t.Fatalf("field state=%v", r.State)
			}
			count++
			want = v
		})
		if err != nil {
			t.Fatal(err)
		}
		if err = s.ObserveActions(func(sv.FieldActionFacts) {}); err != nil {
			t.Fatal(err)
		}
		if n, e := s.Feed(req, true); e != nil || n != len(req) || count != 1 {
			t.Fatalf("n=%d err=%v count=%d", n, e, count)
		}
		got, e := d.DetectInto(req, cfg, nil, &w)
		if e != nil {
			t.Fatal(e)
		}
		fields := 0
		for _, f := range got.Regions.Fields {
			if f.Identifier || f.Location != sv.LocCookie || f.Name != "options" {
				continue
			}
			fields++
			for i, x := range f.Vector[:88] {
				if math.Float32bits(x) != math.Float32bits(want[i]) {
					t.Fatalf("width=%d prefix differs at %d", len(value), i)
				}
			}
		}
		if fields != 1 {
			t.Fatalf("missing cookie value, got %d in %d ranked fields", fields, len(got.Regions.Fields))
		}
	}
}
