//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

func TestLineRecordFieldScope(t *testing.T) {
	f, cfg, w := screenWorker(t)
	const summary = "filename=notes.txt\r\nContent-Type: text/plain\r\n\r\nAnnual summary May"
	form := func(body string) []byte { return bulkRequest("application/x-www-form-urlencoded", body) }
	file := func(body string) []byte {
		return bulkRequest("multipart/form-data; boundary=ExampleX", string(formBody(formPart("data", "; filename=\"test.txt\"", []byte(body)))))
	}
	encoded := url.QueryEscape(summary)
	got, err := f.ScreenInto(form("record="+encoded), cfg, nil, w)
	if err != nil || !got.BaseAlert || got.Alert || got.Review || got.Resolution != secvec.HTTPResolvedMetadata {
		t.Fatalf("summary base %t alert %t review %t resolution %d err %v", got.BaseAlert, got.Alert, got.Review, got.Resolution, err)
	}
	for i, raw := range [][]byte{
		file(summary), form("token=" + encoded), form("next=" + encoded), form("record=" + encoded + "&record=x"),
		form("record=" + url.QueryEscape(encoded)),
		form("record=" + url.QueryEscape(strings.Replace(summary, "\r\n\r\n", "\r\nX-Extra: note\r\n\r\n", 1))),
		[]byte("GET / HTTP/1.1\r\nHost: example.test\r\nX-Document: " + encoded + "\r\n\r\n"),
	} {
		got, err = f.ScreenInto(raw, cfg, nil, w)
		if err != nil || got.Resolution&secvec.HTTPResolvedMetadata != 0 || i == 0 && !got.Alert {
			t.Errorf("case %d base %t alert %t resolution %d err %v", i, got.BaseAlert, got.Alert, got.Resolution, err)
		}
	}
}
