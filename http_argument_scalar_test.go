//go:build minirehs_regions

package secvec

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func scalarRequests(s string) [][]byte {
	q := "v=" + url.QueryEscape(s)
	body, _ := json.Marshal(map[string]string{"v": s})
	return [][]byte{
		[]byte("GET /?" + q + " HTTP/1.1\r\n\r\n"),
		bulkRequest("application/x-www-form-urlencoded", q),
		bulkRequest("application/json", string(body)),
		bulkRequest("multipart/form-data; boundary=ExampleX", string(formBody(formPart("v", "", []byte(s))))),
		[]byte("GET / HTTP/1.1\r\nX-Label: " + s + "\r\n\r\n"),
		[]byte("GET / HTTP/1.1\r\nCookie: v=" + strings.ReplaceAll(url.QueryEscape(s), "+", "%20") + "\r\n\r\n"),
	}
}

func TestCompleteLaunchInFields(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"sh -c pwd", "sh -c 'pwd'", `sh -c "pwd"`} {
		for i, req := range scalarRequests(s) {
			r, err := d.DetectInto(req, cfg, nil, w)
			if err != nil || !r.Alert || r.Review || r.Evidence.Kind != HTTPBehaviorCommand || i == 5 && s == "sh -c pwd" && r.Evidence.Track != ragel.TrackDecoded {
				t.Errorf("mode %d %q alert=%v review=%v evidence=%+v err=%v", i, s, r.Alert, r.Review, r.Evidence, err)
			}
		}
	}
	for _, req := range [][]byte{
		[]byte("GET / HTTP/1.1\r\nX-Label: sh -c\r\nX-Value: pwd\r\n\r\n"),
		[]byte("GET / HTTP/1.1\r\nCookie: key=sh%20-c; other=pwd\r\n\r\n"),
		bulkRequest("multipart/form-data; boundary=ExampleX", string(formBody(formPart("v", "", []byte("sh -c")), formPart("w", "", []byte("pwd"))))),
	} {
		r, err := d.DetectInto(req, cfg, nil, w)
		if err != nil || r.Evidence.Kind == HTTPBehaviorCommand {
			t.Errorf("joined fields, evidence=%+v err=%v", r.Evidence, err)
		}
	}
}

func TestBrowserScalarAcrossCarriers(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"<base href=\"https://assets.example.invalid/\">", "<img name='cookie' src='/local.jpg'>"} {
		for i, b := range scalarRequests(s) {
			r, err := d.DetectInto(b, cfg, nil, w)
			if err != nil || !r.Alert || r.Review || r.Evidence.Kind != HTTPBehaviorActiveMarkup {
				t.Errorf("mode %d %q alert=%v review=%v evidence=%+v err=%v", i, s, r.Alert, r.Review, r.Evidence, err)
			}
		}
	}
}
