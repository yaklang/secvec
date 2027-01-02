//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"fmt"
	"testing"

	"github.com/yaklang/secvec"
)

func TestBindingEndpoints(t *testing.T) {
	_, c, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		json  bool
		body  string
		alert bool
	}{
		{"independent", false, "sku=one\r\nCookie: tone=warm", false},
		{"repeated", false, "sku=one\r\nCookie: sku=one", false},
		{"replacement", false, "sku=one\r\nCookie: sku=two", true},
		{"restored", false, "sku=one; sku=two\r\nCookie: sku=one", false},
		{"separate", false, "sku=one; tone=grey\r\nCookie: sku=one; tone=green", true},
		{"empty", false, "sku=\r\nCookie: sku=two", true},
		{"closing", true, "{\"sku\":\"one\",\"sku\":\"two\",\"sku\":\"one\"}", false},
		{"second-scope", true, "{\"sku\":\"one\",\"sku\":\"two\",\"other\":{\"sku\":\"one\"}}", true},
		{"other-key", true, "{\"sku\":\"one\",\"sku\":\"two\",\"tone\":\"grey\",\"tone\":\"green\",\"sku\":\"one\"}", true},
		{"type-change", true, "{\"sku\":\"one\",\"sku\":false,\"sku\":\"one\"}", true},
		{"numeric-change", true, "{\"qty\":1,\"qty\":2,\"qty\":1}", true},
		{"encoded-change", true, "{\"sku\":\"one\",\"sk\\u0075\":\"two\",\"sku\":\"one\"}", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg := "GET / HTTP/1.1\r\nHost: example.test\r\nCookie: " + tc.body + "\r\n\r\n"
			if tc.json {
				msg = fmt.Sprintf("POST /data HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(tc.body), tc.body)
			}
			r, err := d.DetectInto([]byte(msg), c, nil, w)
			if err != nil || r.Incomplete || r.Alert != tc.alert {
				t.Errorf("got alert=%t incomplete=%t source=%s err=%v", r.Alert, r.Incomplete, r.Attribution.Source, err)
			}
		})
	}
}
