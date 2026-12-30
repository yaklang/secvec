//go:build minirehs_regions

package secvec_tests

import (
	"fmt"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/projector"
)

func authorityPart(key, value string) string {
	return "--boundary\r\nContent-Disposition: form-data; name=\"" + key + "\"\r\n\r\n" + value + "\r\n"
}

func TestPartBindingCommittedAuthority(t *testing.T) {
	const base = 19
	var r ragel.MultipartReader
	for _, tc := range []struct {
		name, key, a, b string
		conflict        bool
	}{
		{"role", "Role", " guest ", "\tOWNER", true},
		{"method", "_method", "patch", "POST", true},
		{"key case", "_METHOD", "patch", "POST", false},
		{"unknown", "kind", "guest", "owner", false},
		{"quoted", "role", "'guest'", "owner", false},
		{"empty", "role", "", "owner", false},
		{"same", "cmd", "STATus", "status", false},
		{"decimal", "price", "+1", ".5", true},
		{"malformed decimal", "price", "1.", ".5.1", false},
		{"ratio", "amount", "2", "100", true},
		{"below ratio", "amount", "2", "99.99", false},
		// The frozen decimal accumulator produces 0.010000000000000002.
		// Its 50x threshold lies just above 0.5. Preserve the arithmetic
		// order across chunks and architectures.
		{"decimal boundary", "amount", "0.01", "0.5", false},
		{"above decimal boundary", "amount", "0.01", "0.5000001", true},
		{"short ratio", "amount", "0.01", "0.49", false},
		{"width", "level", "000001", "5", true},
		{"too wide", "level", "0000001", "5", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first := authorityPart(tc.key, tc.a)
			text := first + authorityPart(tc.key, tc.b) + "--boundary--\r\n"
			for cut := 0; cut <= len(text); cut++ {
				if err := r.Reset(plans.MultipartBody(true, true), base, []byte("boundary"), nil); err != nil {
					t.Fatal(err)
				}
				// Keep only detached events. Both chunks are destroyed before projecting.
				var events [2]ragel.LineBinding
				n := 0
				sink := ragel.MultipartSink{Binding: func(e ragel.LineBinding) {
					if n == len(events) {
						t.Fatal("unexpected extra event")
					}
					events[n] = e
					n++
				}}
				for i, s := range []string{text[:cut], text[cut:]} {
					b := []byte(s)
					if err := r.Feed(b, i == 1, sink); err != nil {
						t.Fatal(err)
					}
					clear(b)
				}
				f, ok := r.Bindings()
				if !ok || f.Next != base+len(text) || f.Status != 0 || f.Names != 1 || f.Rows != 2 || f.Marks != plans.PartFormDisposition|plans.PartFormData || n != 2 || events[0].Repeated || !events[1].Repeated || events[1].FirstSpan != events[0].ValueSpan {
					t.Fatalf("cut %d binding %+v events %d", cut, f, n)
				}
				if err := r.Reset(plans.MultipartBody(true, false), 0, []byte("boundary"), nil); err != nil {
					t.Fatal(err)
				}
				if _, ok := r.Bindings(); ok {
					t.Fatal("binding enabled for unrelated profile")
				}
				var result projector.PartAuthority
				for _, e := range events {
					result.Observe(e)
				}
				if result.Conflict != tc.conflict {
					t.Fatalf("cut %d conflict %t", cut, result.Conflict)
				}
				if tc.conflict {
					view := func(span ragel.GrammarSpan) string {
						if span.RawStart != base+span.Start || span.RawEnd != base+span.End {
							t.Fatalf("cut %d origin %+v", cut, span)
						}
						return text[span.Start:span.End]
					}
					if view(result.Key) != tc.key || view(result.First) != strings.TrimSpace(tc.a) || view(result.Later) != strings.TrimSpace(tc.b) || result.Key.Start < len(first) {
						t.Fatalf("cut %d spans %+v", cut, result)
					}
				}
			}
		})
	}
}

func TestPartBindingEnvelopeDecision(t *testing.T) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w secvec.HTTPRegionWorkspace
	for _, tc := range []struct {
		name, body string
		want       bool
	}{
		{"opposing", authorityPart("role", "guest") + authorityPart("role", "owner"), true},
		{"reused", authorityPart("role", "owner"), false},
		{"different identity", authorityPart("role", "guest") + authorityPart("Role", "owner"), false},
		{"same meaning", authorityPart("role", "guest") + authorityPart("role", "user"), false},
		{"first occurrence", authorityPart("role", "guest") + authorityPart("role", "other") + authorityPart("role", "owner"), true},
		{"file", strings.Replace(authorityPart("role", "guest"), "name=", "filename=", 1) + authorityPart("role", "owner"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := tc.body + "--boundary--\r\n"
			req := fmt.Sprintf("POST /submit HTTP/1.1\r\nHost: test.invalid\r\nContent-Type: multipart/form-data; boundary=boundary\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
			r, err := d.DetectInto([]byte(req), cfg, nil, &w)
			if err != nil {
				t.Fatal(err)
			}
			if r.Alert != tc.want || (r.Evidence.Kind == secvec.HTTPBehaviorHPP) != tc.want {
				t.Fatalf("alert=%t evidence=%+v", r.Alert, r.Evidence)
			}
		})
	}
}
