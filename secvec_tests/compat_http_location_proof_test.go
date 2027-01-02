//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"testing"

	"github.com/yaklang/secvec"
)

func TestLocationProofRoles(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	part := func(name string) []byte {
		return bulkRequest("multipart/form-data; boundary=ExampleX", string(formBody(formPart("upload", "; filename=\""+name+"\"", []byte("text")))))
	}
	for i, q := range []struct {
		b    []byte
		role bool
	}{
		{[]byte("GET /asset/376;pwd HTTP/1.1\r\n\r\n"), true},
		{[]byte("GET /asset/376%3Bpwd HTTP/1.1\r\n\r\n"), true},
		{[]byte("GET /asset/376%3B/pwd HTTP/1.1\r\n\r\n"), false},
		{[]byte("GET /asset/376;pwd.txt HTTP/1.1\r\n\r\n"), false},
		{[]byte("GET /asset/376;sleep+5 HTTP/1.1\r\n\r\n"), false},
		{[]byte("GET /?q=45%257Cpwd HTTP/1.1\r\n\r\n"), true},
		{[]byte("GET / HTTP/1.1\r\nCookie: q=45%257Cpwd\r\n\r\n"), false},
		{part("note-$(pwd).txt"), true},
		{part("invoice-pwd.txt"), false},
		{part("note-$(pwd.txt"), false},
		{part("note-$(title).txt"), false},
		{part("note;pwd.txt"), false},
	} {
		r, err := d.DetectInto(q.b, cfg, nil, w)
		if err != nil || (r.Evidence.Kind == secvec.HTTPBehaviorCommand) != q.role || q.role && !r.Alert {
			t.Errorf("case %d: evidence %+v alert %v error %v", i, r.Evidence, r.Alert, err)
		}
	}
}
