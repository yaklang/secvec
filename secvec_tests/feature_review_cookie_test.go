//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"testing"

	sv "github.com/yaklang/secvec"
)

// Disjoint fields in separate Cookie headers do not compete for a name.
// The conflict check must still fire when the same name changes value.
func TestReviewFactsCookieOwnership(t *testing.T) {
	filter, err := sv.DefaultHTTPFilter()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := sv.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	w := new(sv.HTTPRegionWorkspace)
	for _, tc := range []struct {
		second   string
		conflict bool
	}{
		{"lang=en", false}, {"mode=compact", true}, {"lang=fr", false}, {"mode=wide", true},
	} {
		raw := []byte("GET /catalog HTTP/1.1\r\nHost: example.invalid\r\nCookie: mode=full\r\nCookie: " + tc.second + "\r\n\r\n")
		r, c, o, err := filter.ReviewFactsInto(raw, cfg, nil, w)
		if err != nil {
			t.Fatal(err)
		}
		if (r.Evidence.Kind == sv.HTTPBehaviorTrustHeaderPoison) != tc.conflict || r.Alert != tc.conflict || r.Incomplete || r.Review || len(c) != 0 || len(o) != 0 {
			t.Fatalf("conflict=%t alert=%t review=%t incomplete=%t kind=%d candidates=%d facts=%d", tc.conflict, r.Alert, r.Review, r.Incomplete, r.Evidence.Kind, len(c), len(o))
		}
	}
}
