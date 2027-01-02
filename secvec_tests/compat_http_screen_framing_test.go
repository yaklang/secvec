//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
)

func TestInlineFramingCoverage(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		wire            string
		fields, payload int
		partial         bool
	}{
		{"GET http://store.example?next=/account&n=2 HTTP/1.1", 2, len("/account2"), false},
		{"GET /?q=red blue&n=2 HTTP/1.1", 2, len("red blue2"), true},
		{"GET / HTTP/1.1\r\nCookie: a=1; theme; ; =dark; b=2", 4, len("1theme=dark2"), false},
		{"GET / HTTP/1.1\r\nX-Signature: 0eadbeef", 0, 0, false},
		{"GET / HTTP/1.1\r\nX-Signature: (value)", 1, len("(value)"), false},
		{"GET / HTTP/1.1\r\ncontinuation", 1, len("continuation"), true},
		{"GET / HTTP/1.1\r\nAccept: text/html,application/json,*/*;q=0.8", 0, 0, false},
	} {
		r, err := d.DetectInto([]byte(tc.wire+"\r\n\r\n"), cfg, nil, w)
		if err != nil {
			t.Fatal(err)
		}
		s := r.Regions.Stats
		if s.InputFields != tc.fields || s.PayloadBytes != tc.payload || r.Incomplete != tc.partial || r.Alert || r.Review != tc.partial || r.Regions.Refocused != 0 {
			t.Errorf("%q gave fields=%d bytes=%d partial=%v alert=%v review=%v", tc.wire, s.InputFields, s.PayloadBytes, r.Incomplete, r.Alert, r.Review)
		}
	}
	cfg.Limits.MaxBytes = 4
	r, err := d.DetectInto([]byte("GET / HTTP/1.1\r\nCookie: x=1; unkeyed; y=2\r\n\r\n"), cfg, nil, w)
	if err != nil || !r.Incomplete || !r.Review || r.Regions.Stats.OmittedFields != 1 || r.Regions.Stats.PayloadBytes != 2 {
		t.Fatal("unkeyed cookie did not respect the shared region budget", err)
	}
}
