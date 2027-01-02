//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

func TestMorphemeTaggedFieldOwnership(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{taggedNote, "!!js/function \"function(){return palette.color.pick('" + strings.Repeat("a", 52) + "').name()}\""} {
		for _, mode := range []string{"query", "form", "http", "json"} {
			req, span := islandRequest(t, mode, value)
			a, sh, r, e := d.ShadowResultInto(req, cfg, nil, w, secvec.HTTPInputComplete)
			x := r.Evidence
			if e != nil || !a.Alert || a.Review || a.Incomplete || r.Family != secvec.ClassDeserialization || sh.WouldBlock() || a.Attribution.Source != secvec.HTTPAlertMorpheme ||
				r.Uncertainty&secvec.RequiresFieldContext == 0 || !x.Localized || x.Start < 0 || x.End <= x.Start || x.End > len(req) || !bytes.Equal(req[x.Start:x.End], span) {
				t.Errorf("mode=%s alert=%t family=%s source=%v start/end=%d/%d block=%v err=%v", mode, a.Alert, r.Family, a.Attribution.Source, x.Start, x.End, sh.WouldBlock(), e)
			}
		}
	}
	at := strings.IndexByte(taggedNote, '(') + 1
	for i, req := range []string{
		"GET / HTTP/1.1\r\nHost: example.test\r\nUser-Agent: " + taggedNote + "\r\n\r\n",
		"GET /?a=" + url.QueryEscape(taggedNote[:at]) + "&b=" + url.QueryEscape(taggedNote[at:]) + " HTTP/1.1\r\nHost: example.test\r\n\r\n",
		"GET /?a=" + url.QueryEscape(url.QueryEscape(taggedNote)) + " HTTP/1.1\r\nHost: example.test\r\n\r\n",
	} {
		a, sh, _, e := d.ShadowResultInto([]byte(req), cfg, nil, w, secvec.HTTPInputComplete)
		if e != nil || a.Attribution.Source == secvec.HTTPAlertMorpheme || sh.WouldBlock() {
			t.Errorf("invalid ownership case %d source=%v err=%v", i, a.Attribution.Source, e)
		}
	}
}
