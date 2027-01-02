//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"fmt"
	"github.com/yaklang/secvec"
	"strings"
	"testing"
)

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
