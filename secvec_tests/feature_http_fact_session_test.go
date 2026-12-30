//go:build minirehs_regions

package secvec_tests

import (
	"math"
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
	for _, tc := range []string{"light", "alpha%20beta", "blue%2Fgreen", "%7B%22mode%22%3A%22normal%22%7D", "high+contrast", "hello%3Dworld", "a-b.c", "spring-2026"} {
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
