//go:build minirehs_regions

package secvec

import (
	"bytes"
	"fmt"
	"net/url"
	"strings"
	"testing"
)

func TestMorphemeStylesheetCarriers(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	body := func(media, value string) []byte {
		return []byte(fmt.Sprintf("POST /themes HTTP/1.1\r\nHost: example.test\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", media, len(value), value))
	}
	for _, mode := range []string{"query", "form", "json", "http", "xml"} {
		var req, span []byte
		if mode == "xml" {
			req, span = body("application/xml", themeSheet), []byte(themeSheet)
		} else {
			req, span = islandRequest(t, mode, themeSheet)
		}
		a, sh, r, e := d.ShadowResultInto(req, cfg, nil, w, HTTPInputComplete)
		x := r.Evidence
		// Escaped JSON angles already trigger a confirmation. Only
		// missing attribution should change for this representation.
		sourceOK := a.Attribution.Source == HTTPAlertMorpheme && r.Uncertainty&RequiresFieldContext != 0
		if mode == "json" {
			sourceOK = a.Attribution.Source == HTTPAlertConfirmation
		}
		if e != nil || !a.Alert || a.Review || a.Incomplete || sh.WouldBlock() || r.Family != ClassXXE || !sourceOK ||
			!x.Localized || x.Start < 0 || x.End <= x.Start || x.End > len(req) || !bytes.Equal(req[x.Start:x.End], span) {
			t.Errorf("mode=%s source=%v family=%v alert=%v review=%v block=%v interval=%d/%d err=%v", mode, a.Attribution.Source, r.Family, a.Alert, a.Review, sh.WouldBlock(), x.Start, x.End, e)
		}
	}
	cut := strings.Index(themeSheet, "<f:include")
	for i, req := range [][]byte{
		body("text/plain", themeSheet), body("application/xml", themeSheet[:cut]),
		[]byte("GET /?f=" + url.QueryEscape(themeSheet[:cut]) + "&g=" + url.QueryEscape(themeSheet[cut:]) + " HTTP/1.1\r\nHost: example.test\r\n\r\n"),
		[]byte("GET / HTTP/1.1\r\nHost: example.test\r\nUser-Agent: " + themeSheet + "\r\n\r\n"),
	} {
		a, sh, _, e := d.ShadowResultInto(req, cfg, nil, w, HTTPInputComplete)
		if e != nil || a.Attribution.Source == HTTPAlertMorpheme || sh.WouldBlock() {
			t.Errorf("source %v err %v for unbound field %d", a.Attribution.Source, e, i)
		}
	}
}
