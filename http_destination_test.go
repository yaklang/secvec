//go:build minirehs_regions

package secvec

import (
	"net/url"
	"testing"
)

func TestDestinationSameEndpoint(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	const endpoint = "http://127.0.0.1:6379/status"
	for _, tc := range []struct {
		request []byte
		loc     ParamLocation
	}{
		{[]byte("GET /?url=" + url.QueryEscape(endpoint) + " HTTP/1.1\r\n\r\n"), LocQuery},
		{bulkRequest("application/x-www-form-urlencoded", "url="+url.QueryEscape(endpoint)), LocBody},
		{bulkRequest("application/json", `{"url":"`+endpoint+`"}`), LocBody},
		{bulkRequest("multipart/form-data; boundary=ExampleX", string(formBody(formPart("url", "", []byte(endpoint))))), LocBody},
		{bulkRequest("application/json", `{"url":"http://127.0.0.1","port":"6379/status"}`), ""},
		{bulkRequest("application/json", `{"note":"example `+endpoint+`"}`), ""},
		{bulkRequest("application/json", `{"url":"https://public.invalid:6379/status"}`), ""},
		{[]byte("GET / HTTP/1.1\r\nOrigin: http://localhost:3000\r\n\r\n"), ""},
	} {
		r, err := d.DetectInto(tc.request, cfg, nil, w)
		got := r.Evidence.Kind == HTTPBehaviorSSRF
		if err != nil || got != (tc.loc != "") || got && (!r.Alert || r.Evidence.Location != tc.loc) {
			t.Errorf("evidence %+v alert %t error %v request %q", r.Evidence, r.Alert, err, tc.request)
		}
	}
}
