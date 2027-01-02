//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"encoding/json"
	"net/url"
	"testing"

	"github.com/yaklang/secvec"
)

func TestMorphemeRelativeOwnership(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, e := secvec.DefaultHTTPDetector()
	if e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"form", "query", "json", "http"} {
		req, span := islandRequest(t, mode, relativePages)
		a, sh, r, e := d.ShadowResultInto(req, cfg, nil, w, secvec.HTTPInputComplete)
		x := r.Evidence
		if e != nil || sh.WouldBlock() || !a.Alert || a.Review || a.Incomplete || r.Family != secvec.ClassPathTraversal || r.Uncertainty&secvec.RequiresFieldContext == 0 ||
			!x.Decoded || !x.Localized || x.Start < 0 || x.End <= x.Start || x.End > len(req) || !bytes.Equal(req[x.Start:x.End], span) {
			t.Errorf("mode=%s family=%v source=%v interval=%v err=%v", mode, r.Family, a.Attribution.Source, x, e)
		}
	}
	for i, s := range []string{
		"GET /?a=" + url.QueryEscape("..∕") + "&b=" + url.QueryEscape("..∕guide∕cover") + " HTTP/1.1\r\nHost: docs.example.test\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: docs.example.test\r\nReferer: " + relativePages + "\r\n\r\n",
	} {
		a, sh, _, e := d.ShadowResultInto([]byte(s), cfg, nil, w, secvec.HTTPInputComplete)
		if e != nil || sh.WouldBlock() || a.Attribution.Source == secvec.HTTPAlertMorpheme {
			t.Errorf("unbound %d source=%v err=%v", i, a.Attribution.Source, e)
		}
	}
}

func TestMorphemeNetworkFileRole(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, e := secvec.DefaultHTTPDetector()
	if e != nil {
		t.Fatal(e)
	}
	const file = `\\themes.example.test\packages\preview.dll`
	for _, mode := range []string{"query", "form", "json", "http"} {
		for i, value := range []string{file, file, `\\themes.example.test\packages\readme.txt`, `C:\packages\preview.dll`, `\\themes.example.test\preview.dll`} {
			key := "file"
			if i == 1 {
				key = "note"
			}
			span := []byte(url.QueryEscape(value))
			input := key + "=" + string(span)
			switch mode {
			case "json":
				quoted, err := json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				span = quoted[1 : len(quoted)-1]
				input = `{"` + key + `":` + string(quoted) + "}"
			case "http":
				input = "GET /?" + input + " HTTP/1.1\r\nHost: example.test\r\n\r\n"
			}
			req, err := secvec.FrameModeBytes(mode, input)
			if err != nil {
				t.Fatal(err)
			}
			a, sh, r, err := d.ShadowResultInto(req, cfg, nil, w, secvec.HTTPInputComplete)
			x := r.Evidence
			if err != nil || sh.WouldBlock() || (a.Attribution.Source == secvec.HTTPAlertMorpheme) != (i == 0) ||
				i == 0 && (!a.Alert || a.Review || a.Incomplete || r.Family != secvec.ClassPathTraversal || r.Uncertainty&secvec.RequiresFieldContext == 0 ||
					!x.Localized || x.Start < 0 || x.End <= x.Start || x.End > len(req) || !bytes.Equal(req[x.Start:x.End], span)) {
				t.Errorf("mode=%s case=%d family=%v source=%v interval=%v err=%v", mode, i, r.Family, a.Attribution.Source, x, err)
			}
		}
	}
}
