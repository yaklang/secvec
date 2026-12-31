//go:build minirehs_regions

package secvec

import (
	"fmt"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"testing"
)

func TestCommittedHeaderMarksAreNotRoleMasks(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w HTTPRegionWorkspace
	defer w.Close()
	for i, c := range []struct {
		host string
		bad  bool
	}{
		{"example.invalid", false}, {"example.invalid:8080", false}, {"[::1]:8080", false},
		{"alpha.invalid/b", true}, {"normal.invalid", false}, {"alpha.invalid@beta", true},
	} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			wire := []byte("GET / HTTP/1.1\r\nHost: " + c.host + "\r\nX-Memo: a/b\r\nAccept: text/plain\r\n\r\n")
			r, e := d.DetectInto(wire, cfg, nil, &w)
			if e != nil {
				t.Fatal(e)
			}
			if got := r.Regions.Stats.TrustHeaders&HTTPTrustSyntaxInjection != 0; got != c.bad {
				t.Errorf("observed trust syntax=%t expected=%t", got, c.bad)
			}
			var s FieldSession
			var count int
			if e = s.ResetHTTP(plans.FlowRequest, 0, func(r FieldResult) {
				p := r.Identity.Property
				if r.Identity.Part == plans.FlowHeaderValue && p.Role == plans.HeaderHost {
					count++
					if (r.Signals.PropertyTags&plans.MarkHost != 0) != c.bad {
						t.Error("committed tags disagree with the raw occurrence")
					}
					if p.ValueMask&plans.MarkHost == 0 {
						t.Fatal("missing capability")
					}
				}
			}); e != nil {
				t.Fatal(e)
			}
			for j := range wire {
				if n, err := s.Feed(wire[j:j+1], j+1 == len(wire)); n != 1 || err != nil {
					t.Fatal(n, err)
				}
			}
			if count != 1 {
				t.Fatal(count)
			}
		})
	}
}

func TestCommittedScopedKeyDoesNotCreateAHeader(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w HTTPRegionWorkspace
	defer w.Close()
	for _, body := range []string{"{\"host\":\"demo.example/path\"}", "{\"headers\":{\"X-Forwarded-Host\":\"app.invalid\"},\"n\":7}", "{\"items\":[{\"Host\":\"a/b\"},{\"Host\":\"c\"}]}"} {
		req := []byte(fmt.Sprintf("POST /notes HTTP/1.1\r\nHost: a.invalid\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body))
		var s FieldSession
		keys := 0
		err := s.ResetHTTP(plans.FlowRequest, 0, func(r FieldResult) {
			if r.Identity.Part != plans.FlowJSONString {
				return
			}
			keys++
			if r.KeyStart <= 0 || r.KeyStart >= r.KeyEnd || r.KeyEnd > r.Facts.RawStart || r.Identity.Property != (ragel.PropertyIdentity{}) {
				t.Errorf("scoped field identity %d:%d @%d role=%d", r.KeyStart, r.KeyEnd, r.Facts.RawStart, r.Identity.Property.Role)
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.Feed(req, true); err != nil || keys == 0 {
			t.Fatal(err, keys)
		}
		r, err := d.DetectInto(req, cfg, nil, &w)
		if err != nil || r.Regions.Stats.TrustHeaders != 0 {
			t.Errorf("trust=%d err=%v", r.Regions.Stats.TrustHeaders, err)
		}
	}
}
