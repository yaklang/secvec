//go:build secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/secvec"
	"testing"
)

func TestResponseCookieAttributesStayIsolated(t *testing.T) {
	req := []byte("GET / HTTP/1.1\r\nHost: example.org\r\nCookie: pref=a+b; theme=light\r\n\r\n")
	resp := []byte("HTTP/1.1 200 OK\r\nSet-Cookie: pref=blue; Path=/; Expires=Tue, 02 Mar 2032 12:00:00 GMT; Secure; HTTPOnly; secure\r\nsET-cOOKie: theme=dark; Path=/; SameSite=Lax; Secure\r\nContent-Length: 0\r\n\r\n")
	ws := new(secvec.FlowWorkspace)
	f := secvec.DissectHTTPInto(req, resp, ws)
	st := ws.ScanStats()
	if st.SetCookieFields != 2 || st.SetCookieAttributes != 8 || st.SetCookieDuplicateAttributes != 1 || st.SetCookieAnomalies != 0 || st.CookieDuplicates != 0 || st.Incomplete {
		t.Fatal(st)
	}
	for _, slot := range f.Params {
		if slot.Location == secvec.LocCookie && slot.Value != "a+b" && slot.Value != "light" {
			t.Fatal("response attribute became a request field")
		}
	}
	secvec.DissectHTTPInto(nil, []byte("HTTP/1.1 200 OK\r\nSet-Cookie: bare; attr=\"text\r\n\r\n"), ws)
	if got := ws.ScanStats(); got.SetCookieFields != 1 || got.SetCookieAnomalies != 2 || got.SetCookieDuplicateAttributes != 0 || got.Incomplete {
		t.Fatal(got)
	}
	secvec.DissectHTTPInto(req, nil, ws)
	if got := ws.ScanStats(); got.SetCookieFields|got.SetCookieAttributes|got.SetCookieAnomalies|got.SetCookieDuplicateAttributes != 0 {
		t.Fatal("stale response")
	}
}
