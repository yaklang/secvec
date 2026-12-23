//go:build minirehs_regions

package secvec

import (
	"net/url"
	"testing"
)

func TestDirectoryFilterIsolation(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	const search = "(|(cn=East Team)(cn=West Team))"
	for _, raw := range [][]byte{
		[]byte("GET /?filter=" + url.QueryEscape(search) + " HTTP/1.1\r\n\r\n"),
		bulkRequest("application/x-www-form-urlencoded", "filter="+url.QueryEscape(search)),
		bulkRequest("application/json", `{"ldapFilter":"`+search+`"}`),
		bulkRequest("multipart/form-data; boundary=ExampleX", string(formBody(formPart("filter", "", []byte(search))))),
	} {
		r, err := d.DetectInto(raw, cfg, nil, w)
		if err != nil || r.Alert {
			t.Errorf("%q source %s evidence %+v error %v", raw, r.Attribution.Source, r.Evidence, err)
		}
	}
	const other = "note) ( department = * )"
	for _, raw := range [][]byte{
		[]byte("GET /?filter=" + url.QueryEscape(search) + "&input=" + url.QueryEscape(other) + " HTTP/1.1\r\n\r\n"),
		bulkRequest("application/json", `{"filter":"`+search+`","input":"`+other+`"}`),
		bulkRequest("application/x-www-form-urlencoded", "filter="+url.QueryEscape("note） （ ｄｅｐａｒｔｍｅｎｔ ＝ ＊ ）")),
	} {
		r, s, err := d.ShadowInto(raw, cfg, nil, w, HTTPShadowOptions{Input: HTTPInputComplete})
		if err != nil || !r.Alert || r.Evidence.Kind != HTTPBehaviorQueryOperator || s.WouldBlock() {
			t.Errorf("%q %s %+v %s %v", raw, r.Attribution.Source, r.Evidence, s.Action, err)
		}
	}
}
