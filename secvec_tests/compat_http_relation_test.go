//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

func TestPlacedLabels(t *testing.T) {
	f, cfg, w := screenWorker(t)
	const page = "Referer: https://reader.example.test/home\r\n"
	const val = "shelf%7Chead%7Csection"
	const field = "collection=" + val
	const other = "pair=" + val
	const param = "description=%7B%22title%22%3A%22Beautiful%20Garden%20Ideas%20%26%20More%20%7C%20Weekly%22%7D"
	serial := "subject=" + url.QueryEscape(`{"section":"Painting, Photography, Theater, & More | Arts\n"}`)
	run := func(ref, body string) secvec.HTTPFilterResult {
		t.Helper()
		req := "POST /topics HTTP/1.1\r\nHost: example.test\r\n" + ref + "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
		r, err := f.ScreenInto([]byte(req), cfg, nil, w)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, s := range []string{field, field + "&" + other, "p=Q.&" + other + "&" + field + "&p=.W", param, serial, strings.ReplaceAll(serial, "+", "%20")} {
		r := run(page, s)
		if r.Alert || r.Review || r.Incomplete || r.Resolution != secvec.HTTPResolvedMetadata || r.Attribution != (secvec.HTTPAttribution{}) {
			t.Errorf("body=%s result base=%v alerts=%v review=%v incomplete=%v resolution=%v", s, r.BaseAlert, r.Alert, r.Review, r.Incomplete, r.Resolution)
		}
	}
	if r := run("", field); r.Resolution != 0 || !r.Review || r.Alert {
		t.Error("lost pending review without page evidence", r.Resolution, r.Alert, r.Review)
	}
	if r := run("", "collection=shelf%7Ctail%7Csection"); r.Resolution != 0 || !r.Alert {
		t.Error("lost alert without page evidence", r.Resolution, r.Alert)
	}
	for i, body := range []string{field + "&collection=none", "collection=none&" + field, field + "&" + field, field + "&x=%00", field + "&x=%3Bhostname%3B",
		field + "&" + param, field + "&y=%7B%7Bx%7D%7D", field + "&" + other + "&z=echo%7Ctail%20word", "return_url=" + val, field + "%0A"} {
		if r := run(page, body); r.Resolution != 0 {
			t.Errorf("case %d incorrectly resolved %v", i, r.Resolution)
		}
	}
	for _, body := range []string{field + "&x=%00", field + "&x=%3Bhostname%3B", serial + "&x=%00"} {
		if r := run(page, body); !r.Alert || r.Resolution != 0 {
			t.Errorf("lost independent evidence %q", body)
		}
	}
	cfg.Selection.MinK, cfg.Selection.MaxK = 1, 1
	if r := run(page, other+"&"+field); r.Resolution != 0 || !r.Alert && !r.Review {
		t.Error("evicted cue", r.Resolution, r.Alert, r.Review)
	}
	cfg.Limits.MaxBytes = 16
	if r := run(page, field); !r.Incomplete || r.Resolution != 0 || !r.Alert && !r.Review {
		t.Error("incomplete label", r.Resolution, r.Alert, r.Review)
	}
}
