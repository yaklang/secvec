//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestHTTPShadowEnvelope(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	opts := secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete}
	for _, v := range []string{"HTTP/9.9", "HTTP/", "HTTP/2.0", " HTTP/1.1", "HTTP/1.1\r"} {
		req := []byte(strings.Replace(shadowExample, "HTTP/1.1", v, 1))
		r, s, err := d.ShadowInto(req, cfg, nil, w, opts)
		if err != nil || !r.Alert || s.Action != secvec.HTTPReview || s.Reasons&secvec.HTTPUnsupportedRequestLine == 0 || s.Status&secvec.HTTPStatusProtocolError == 0 || s.ValueTested {
			t.Fatalf("%q: %+v, %v", v, s, err)
		}
	}
	for _, wire := range []bool{true, false} {
		w.SetFramingOptions(secvec.HTTPFramingOptions{WireMessage: wire})
		for _, line := range []string{"GET\t / HTTP/1.1", "GET  / HTTP/1.1", "GET / HTTP/1.1", "OPTIONS * HTTP/1.0", strings.Repeat("x", 33) + " / HTTP/1.1"} {
			for _, end := range []string{"\r\n", "\n"} {
				_, s, err := d.ShadowInto([]byte(line+end+end), cfg, nil, w, opts)
				good := (line == "GET / HTTP/1.1" || line == "OPTIONS * HTTP/1.0") && (end == "\r\n" || !wire)
				if err != nil || (s.Reasons&secvec.HTTPUnsupportedRequestLine == 0) != good {
					t.Fatalf("%q wire=%v: %+v %v", line+end, wire, s, err)
				}
			}
		}
	}
	for _, ww := range []*secvec.HTTPRegionWorkspace{w, nil} {
		bad := cfg
		if ww != nil {
			bad.Limits.MaxBytes = -1
		}
		_, s, err := d.ShadowInto([]byte(shadowExample), bad, nil, ww, opts)
		if err == nil || s.Status&secvec.HTTPStatusModelError != 0 || s.Status&secvec.HTTPStatusConfigurationError == 0 || s.Action != secvec.HTTPReview || s.Reasons&secvec.HTTPInvalidConfiguration == 0 {
			t.Error(s, err)
		}
	}
	_, s, err := d.ShadowInto([]byte(shadowExample), cfg, nil, w, opts)
	if !s.WouldBlock() || s.Basis != secvec.HTTPBasisPipeline || err != nil {
		t.Fatal("stale state", s, err)
	}
}

func TestHTTPShadowPrefersBoundTrack(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	// The complete numeric comparison binds on the decoded track only.
	// Splitting it at a JSON boundary must never supply that relation.
	const spaced = "18' AND 51=23-- -"
	for _, tc := range []struct {
		body  string
		want  bool
		track ragel.TrackKind
	}{
		{`{"item":"18'/**/AnD/**/51=23-- -"}`, true, ragel.TrackDecoded},
		{`{"item":"` + spaced + `"}`, true, ragel.TrackRaw},
		{`{"item":"18'/**/AnD/**/","other":"51=23-- -"}`, false, 0},
		{`{"item":"18'/**/AnD/**/51","other":"=23-- -"}`, false, 0},
		{`{"item":"51=23","other":"18"}`, false, 0},
	} {
		raw := bulkRequest("application/json", tc.body)
		r, s, err := d.ShadowInto(raw, cfg, nil, w, secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete})
		if err != nil || (s.Basis == secvec.HTTPBasisPredicate) != tc.want ||
			tc.want && (!r.Alert || r.Evidence.Kind != secvec.HTTPBehaviorSQL || r.Evidence.Track != tc.track) ||
			!tc.want && s.WouldBlock() {
			t.Errorf("want predicate %t on track %d, got evidence %+v basis %d action %v error %v", tc.want, tc.track, r.Evidence, s.Basis, s.Action, err)
		}
	}
}
