//go:build minirehs_regions

package secvec

import (
	"bytes"
	"net/url"
	"testing"
)

func TestMorphemeRelativeOwnership(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, e := DefaultHTTPDetector()
	if e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"form", "query", "json", "http"} {
		req, span := islandRequest(t, mode, relativePages)
		a, sh, r, e := d.ShadowResultInto(req, cfg, nil, w, HTTPInputComplete)
		x := r.Evidence
		if e != nil || sh.WouldBlock() || !a.Alert || a.Review || a.Incomplete || r.Family != ClassPathTraversal || r.Uncertainty&RequiresFieldContext == 0 ||
			!x.Decoded || !x.Localized || x.Start < 0 || x.End <= x.Start || x.End > len(req) || !bytes.Equal(req[x.Start:x.End], span) {
			t.Errorf("mode=%s family=%v source=%v interval=%v err=%v", mode, r.Family, a.Attribution.Source, x, e)
		}
	}
	for i, s := range []string{
		"GET /?a=" + url.QueryEscape("..∕") + "&b=" + url.QueryEscape("..∕guide∕cover") + " HTTP/1.1\r\nHost: docs.example.test\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: docs.example.test\r\nReferer: " + relativePages + "\r\n\r\n",
	} {
		a, sh, _, e := d.ShadowResultInto([]byte(s), cfg, nil, w, HTTPInputComplete)
		if e != nil || sh.WouldBlock() || a.Attribution.Source == HTTPAlertMorpheme {
			t.Errorf("unbound %d source=%v err=%v", i, a.Attribution.Source, e)
		}
	}
}
