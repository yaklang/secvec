//go:build minirehs_regions

package secvec

import (
	"fmt"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// This hook is private to the test. It measures submissions to the
// independent batched region scanner after the parameter cursor has
// committed the same field. A second consumer of a detached fact is fine.
// Require physical identity, the same interval, role and complete mask.
// An unrelated header, a separately normalized spelling or another slot
// with equal contents is not a replay of this field.
func TestFeatureNoRegionReplayAfterFraming(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, value string
		calls       int
		role        ragel.Role
		dense       bool
	}{
		{"call", "price(sum(item))", 1, plans.QueryValue, false},
		{"percent", "blue%20green", 0, plans.QueryValue, false},
		{"partial", "price(item", 0, plans.QueryValue, false},
		{"dense-query", "price(sum(item))", 1, plans.QueryValue, true},
		{"form", "price(sum(item))", 1, plans.FormValue, false},
		{"form-percent", "blue%20green", 0, plans.FormValue, false},
		{"cookie", "price(sum(item))", 1, plans.CookieValue, false},
		{"cookie-percent", "blue%20green", 0, plans.CookieValue, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, cfg, w := screenWorker(t)
			cfg.DisableSparseActive = tc.dense
			head, tail := "GET /?note=", " HTTP/1.1\r\nHost: example.test\r\n\r\n"
			switch tc.role {
			case plans.FormValue:
				head = fmt.Sprintf("POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\nnote=", len("note=")+len(tc.value))
				tail = ""
			case plans.CookieValue:
				// An explicit separator commits this value before the CRLF.
				head, tail = "GET / HTTP/1.1\r\nCookie: note=", ";\r\n\r\n"
			}
			raw := []byte(head + tc.value + tail)
			value := raw[len(head) : len(head)+len(tc.value)]
			var deliveries, overlap, decoded, lazyMorph int
			w.dispatchFn = func(out ragel.RegionOutput) {
				m := out.Meta()
				before := out.Facts().Activity()
				if m.Origin.Owns(value) {
					deliveries++
					_, f := w.frame.batch.formProjection.Fields()
					if tc.role == plans.CookieValue {
						_, f = w.frame.batch.listProjection.Fields()
					}
					if f.Role != tc.role || f.RawStart != len(head) || f.RawEnd != len(head)+len(value) {
						t.Errorf("region and projection do not share a committed field: role=%d interval=[%d,%d)", f.Role, f.RawStart, f.RawEnd)
					}
					if p, ok := out.Facts().Profile(ragel.TrackRaw); ok && p.Width == f.Raw.Bytes && p.Mask == f.Raw.Mask {
						overlap += p.Width
					}
					if p, ok := out.Facts().Profile(ragel.TrackDecoded); ok && p.Width == f.Derived.Bytes && p.Mask == f.Derived.Mask && f.Derived.Transform == 0 && strings.Contains(tc.value, "%") {
						decoded += p.Width
					}
				}
				w.dispatchRegionOutput(out)
				if m.Origin.Owns(value) && !before.Morpheme && out.Facts().Activity().Morpheme {
					lazyMorph++
				}
			}
			result, err := d.DetectInto(raw, cfg, nil, w)
			if err != nil {
				t.Fatal(err)
			}
			s := result.Regions.Stats.ParameterText
			if tc.role == plans.CookieValue {
				s = result.Regions.Stats.CookieText
			}
			if s.Fields != 2 || s.RawBytes != len(value)+len("note") || s.Calls != tc.calls || s.MatcherSteps != s.RawBytes+s.DerivedBytes-s.SharedBytes {
				t.Fatalf("framing coverage lost: %+v", s)
			}
			// Only identify a second producer when the independent scanner
			// reports a full profile. The activity bit alone is not a counter
			// of lexeme construction and never causes this test to fail.
			if deliveries > 1 || overlap != 0 || decoded != 0 || result.Regions.Refocused != 0 {
				t.Errorf("already projected field: region deliveries=%d same raw bytes=%d same decoded extent=%d lazy morpheme activations=%d refocus=%d",
					deliveries, overlap, decoded, lazyMorph, result.Regions.Refocused)
			}
		})
	}
}
