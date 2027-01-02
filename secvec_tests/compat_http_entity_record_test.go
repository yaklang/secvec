//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"strconv"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

func TestEntityRecordScreen(t *testing.T) {
	f, cfg, w := screenWorker(t)
	run := func(path, body string) secvec.HTTPFilterResult {
		t.Helper()
		in := "POST " + path + " HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/json\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
		r, err := f.ScreenInto([]byte(in), cfg, nil, w)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	v := encodeRecordQuotes(productList)
	p := `"document":"` + v + `"`
	r := run("/inventory", "{"+p+"}")
	if !r.BaseAlert || r.Alert || r.Review || r.Incomplete || r.Resolution != secvec.HTTPResolvedMetadata {
		t.Fatalf("base=%t alert=%t review=%t incomplete=%t proof=%d", r.BaseAlert, r.Alert, r.Review, r.Incomplete, r.Resolution)
	}
	for _, pair := range []string{
		p + "," + p, p + `,"document":"copy"`, `"token":"` + v + `"`, `"next":"` + v + `"`,
		strings.Replace(p, "T-shirt", "T-shirt&amp;hat", 1),
		strings.Replace(p, "T-shirt", "https://example.test", 1),
		strings.Replace(p, "T-shirt", "T-shirt%21", 1),
		strings.Replace(p, "T-shirt", "T-shirt&lt;b&gt;", 1),
		strings.Replace(p, "T-shirt", "T-shirt?", 1),
		strings.Replace(p, "&quot;", "&#34;", 1),
	} {
		if r := run("/inventory", "{"+pair+"}"); r.Resolution != 0 {
			t.Fatalf("unexpected resolution %d for %q", r.Resolution, pair)
		}
	}
	if r := run("/inventory?line=a%00b", "{"+p+"}"); !r.Alert || r.Signals&secvec.HTTPEncodedNUL == 0 || r.Resolution != 0 {
		t.Fatal("unrelated evidence lost")
	}
	if r := run("/inventory", "{"+p); !r.Incomplete || !r.Alert && !r.Review || r.Resolution != 0 {
		t.Fatal("accepted incomplete input")
	}
}
