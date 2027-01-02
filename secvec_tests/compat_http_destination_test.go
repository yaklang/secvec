//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"net/url"
	"testing"

	"github.com/yaklang/secvec"
)

func TestDestinationSameEndpoint(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	const endpoint = "http://127.0.0.1:6379/status"
	for _, tc := range []struct {
		request []byte
		loc     secvec.ParamLocation
	}{
		{[]byte("GET /?url=" + url.QueryEscape(endpoint) + " HTTP/1.1\r\n\r\n"), secvec.LocQuery},
		{bulkRequest("application/x-www-form-urlencoded", "url="+url.QueryEscape(endpoint)), secvec.LocBody},
		{bulkRequest("application/json", `{"url":"`+endpoint+`"}`), secvec.LocBody},
		{bulkRequest("multipart/form-data; boundary=ExampleX", string(formBody(formPart("url", "", []byte(endpoint))))), secvec.LocBody},
		{bulkRequest("application/json", `{"url":"http://127.0.0.1","port":"6379/status"}`), ""},
		{bulkRequest("application/json", `{"note":"example `+endpoint+`"}`), ""},
		{bulkRequest("application/json", `{"url":"https://public.invalid:6379/status"}`), ""},
		{[]byte("GET / HTTP/1.1\r\nOrigin: http://localhost:3000\r\n\r\n"), ""},
	} {
		r, err := d.DetectInto(tc.request, cfg, nil, w)
		got := r.Evidence.Kind == secvec.HTTPBehaviorSSRF
		if err != nil || got != (tc.loc != "") || got && (!r.Alert || r.Evidence.Location != tc.loc) {
			t.Errorf("evidence %+v alert %t error %v request %q", r.Evidence, r.Alert, err, tc.request)
		}
	}
}

func TestNavigationObservationAndResourceBoundaries(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	const next = "//remote.invalid/page"
	for _, tc := range []struct {
		request []byte
		want    bool
	}{
		{[]byte("GET /?returnUrl=" + url.QueryEscape(next) + " HTTP/1.1\r\n\r\n"), true},
		{[]byte("GET /?redirectUrl=" + url.QueryEscape("//cdn.catalog.example/?src=home&lang=en") + " HTTP/1.1\r\nHost: www.catalog.example\r\n\r\n"), false},
		{bulkRequest("application/x-www-form-urlencoded", "forward="+url.QueryEscape(next)), true},
		{bulkRequest("application/json", `{"next":"//remote.invalid/page"}`), true},
		{bulkRequest("application/json", `{"q":"／／remote.invalid"}`), true},
		{bulkRequest("application/json", `{"q":"//remote.invalid:8443/x"}`), true},
		{bulkRequest("application/json", `{"next":"https:.remote.invalid"}`), true},
		{bulkRequest("application/json", `{"redirect_uri":"%00https://remote.invalid/"}`), true},
		{bulkRequest("application/json", `{"redirect_uri":"https://ev%u0131l.example/cb"}`), true},
		{bulkRequest("application/json", `{"redirect_uri":"intent://remote.invalid/#Intent;scheme=https;action=android.intent.action.VIEW;end"}`), true},
		{bulkRequest("text/plain; charset=utf-8", "///remote.invalid/account"), true},
		{bulkRequest("application/json", `{"next":"\\remote.invalid"}`), false},
		{bulkRequest("application/json", `{"next":"//","name":"remote.invalid"}`), false},
		{bulkRequest("application/json", `{"name":"//assets.example/path"}`), false},
		{bulkRequest("application/json", `{"destination_url":"/api/redirect?forward_url=https%3A%2F%2Fother.example"}`), false},
		{bulkRequest("application/x-www-form-urlencoded", "TargetUrl="+url.QueryEscape(next)), false},
		{[]byte("GET /?bcn=" + url.QueryEscape("//example.org/") + " HTTP/1.1\r\n\r\n"), false},
		{[]byte("GET /?url=" + url.QueryEscape(next) + " HTTP/1.1\r\n\r\n"), false},
	} {
		r, s, err := d.ShadowInto(tc.request, cfg, nil, w, secvec.HTTPShadowOptions{Input: secvec.HTTPInputComplete})
		if err != nil || r.Alert != tc.want || r.Evidence.Kind == secvec.HTTPBehaviorOpenRedirect && (s.WouldBlock() || r.Evidence.Kind.Family() != secvec.ClassOpenRedirect) {
			t.Errorf("%q got alert %v source %v res %v evidence %+v action %v err %v", tc.request, r.Alert, r.Attribution.Source, r.Resolution, r.Evidence, s.Action, err)
		}
	}
}

func TestWirePathNormalizationAndStructuredRPCBoundaries(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		request []byte
		want    bool
		loc     secvec.ParamLocation
	}{
		{[]byte("GET //admin HTTP/1.1\r\nHost: shop.example\r\n\r\n"), true, secvec.LocPath},
		{[]byte("GET /%2e%2e;/admin HTTP/1.1\r\nHost: shop.example\r\n\r\n"), true, secvec.LocPath},
		{[]byte("GET //static/app.js HTTP/1.1\r\nHost: shop.example\r\n\r\n"), false, ""},
		{bulkRequest("application/json", `{"jsonrpc":"2.0","method":"../../internal/admin","id":1}`), true, secvec.LocBody},
		{bulkRequest("application/json", `{"jsonrpc":"2.0","method":"user.getProfile","id":1}`), false, ""},
	} {
		r, err := d.DetectInto(tc.request, cfg, nil, w)
		if err != nil || r.Alert != tc.want || (tc.want && r.Evidence.Location != tc.loc) {
			t.Errorf("%q got alert=%t evidence=%+v err=%v", tc.request, r.Alert, r.Evidence, err)
		}
	}
}
