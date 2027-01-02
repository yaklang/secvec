//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
)

func TestHeaderTerminalOperation(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		header string
		loc    secvec.ParamLocation
	}{
		{"Content-Type: text/plain; uname -s", secvec.LocHeader},
		{"Authorization: Bearer value; pwd", secvec.LocHeader},
		{"Proxy-Authorization: Basic value; whoami", secvec.LocHeader},
		{"Accept-Language: fr; uname -s", secvec.LocHeader},
		{"Cookie: sid=demo; whoami", secvec.LocCookie},
		{"Cookie: sid=demo; uname -s; theme=light", secvec.LocCookie},
		{"Cookie: whoami", ""},
		{"Cookie: whoami=; sid=demo", ""},
		{"Cookie: sid=demo; id", ""},
		{"Cookie: sid=demo; _raw=whoami", ""},
		{"Cookie: sid=demo; uname; -s", ""},
		{"Cookie: sid=demo; value=whoami", ""},
		{"Accept-Language: en-US; id", ""},
		{"Accept-Language: fr; q=0.8, en;q=0.5", ""},
		{"Content-Type: text/plain; charset=utf-8", ""},
		{"Content-Type: text/plain; name=whoami", ""},
		{"X-Note: command; pwd", ""},
		{"X-Api-Key: token; field=whoami", ""},
		{"Authorization: Bearer token; user=whoami", ""},
		{"Authorization: Bearer value; pwd example", ""},
		{"Authorization: Bearer value;\r\nX-Extra: whoami", ""},
	} {
		req := []byte("GET / HTTP/1.1\r\nHost: app.invalid\r\n" + tc.header + "\r\n\r\n")
		r, err := d.DetectInto(req, cfg, nil, w)
		got := r.Evidence.Kind == secvec.HTTPBehaviorCommand
		if err != nil || got != (tc.loc != "") || got && (!r.Alert || r.Evidence.Location != tc.loc) {
			t.Errorf("%q evidence %+v alert %t err %v", tc.header, r.Evidence, r.Alert, err)
		}
	}
}
