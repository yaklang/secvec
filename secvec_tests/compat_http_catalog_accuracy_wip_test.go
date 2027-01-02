//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/secvec"
	"strconv"
	"testing"
)

func TestCatalogScreen(t *testing.T) {
	f, cfg, w := screenWorker(t)
	const ref = "Referer: https://example.test/page\r\n"
	const form = "application/x-www-form-urlencoded"
	const object = "application/json"
	run := func(path, ref, media, body string) secvec.HTTPFilterResult {
		t.Helper()
		req := "POST " + path + " HTTP/1.1\r\nHost: example.test\r\n" + ref + "Content-Type: " + media + "\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
		r, err := f.ScreenInto([]byte(req), cfg, nil, w)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	body := "titles=" + escapeRecord(catalogParts)
	obj := `{"filter":"` + catalogFacet + `"}`
	for _, tc := range []struct{ media, body string }{{form, body}, {object, obj}} {
		r := run("/items", ref, tc.media, tc.body)
		if r.Alert || r.Review || r.Incomplete || r.Resolution != secvec.HTTPResolvedTitle || r.Attribution != (secvec.HTTPAttribution{}) {
			t.Errorf("unresolved %s base=%t alert=%t review=%t inc=%t signals=%v resolution=%v", tc.media, r.BaseAlert, r.Alert, r.Review, r.Incomplete, r.Signals, r.Resolution)
		}
		if r := run("/items", "", tc.media, tc.body); r.Resolution != 0 || !r.Alert {
			t.Errorf("missing context %s alert=%t", tc.media, r.Alert)
		}
		if r := run("/items?key=ok%00more", ref, tc.media, tc.body); !r.Alert || r.Signals&secvec.HTTPEncodedNUL == 0 || r.Resolution != 0 {
			t.Fatal("lost unrelated evidence", tc.media)
		}
	}
	for i, x := range []string{body + "&titles=copy", "titles=a&" + body, body + "&list=" + escapeRecord(catalogParts), body + "%3Bother", body + "%20", "target=" + escapeRecord(catalogParts), "titles=" + escapeRecord(escapeRecord(catalogParts))} {
		if r := run("/items", ref, form, x); r.Resolution&secvec.HTTPResolvedTitle != 0 {
			t.Error("unjustified resolution", i)
		}
	}
	cfg.Limits.MaxBytes = 32
	if r := run("/items", ref, form, body); !r.Incomplete || r.Resolution != 0 || !r.Alert && !r.Review {
		t.Fatal("truncated caption")
	}
}
