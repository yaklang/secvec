//go:build minirehs_regions

package secvec

import (
	"fmt"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func historyBody(crumb, span string) string {
	return `{"sent_at":"2026-01-01T12:00:00.000Z"}` + "\n" + `{"type":"transaction"}` + "\n" + `{"breadcrumbs":[` + crumb + `],"spans":[` + span + `],"type":"transaction"}`
}

func historyRequest(body string) []byte {
	return []byte(fmt.Sprintf("POST /history HTTP/1.1\r\nHost: inbox.example.test\r\nReferer: https://shop.example.test/\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s", len(body), body))
}

// A high request score is still routed through the review model.
func TestHistoryHighRequest(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, e := DefaultHTTPDetector()
	if e != nil {
		t.Fatal(e)
	}
	body := historyBody(`{"timestamp":1.5,"data":{"status_code":201,"url":"//assets.example.test/api/catalog","method":"POST"},"category":"fetch","type":"http"}`, "")
	r, e := d.DetectInto(historyRequest(body), cfg, nil, w)
	if e != nil || !r.BaseAlert || !w.values.requestHigh || r.Resolution != 0 || r.Outcome != HTTPReviewPassed || r.ReviewFields != 1 {
		t.Fatalf("high request bypassed the reviewer: %v %v %d %v", r.Resolution, r.Outcome, r.ReviewFields, e)
	}
}

func TestRecordedPathPreservesArguments(t *testing.T) {
	for _, q := range []string{"//store.example.test/products/53", "//store.example.test/catalog/../bin/config", "//store.example.test/a?x=u,v&y=cat/id", "//store.example.test/a?x=%24", "//store.example.test/one/two(0)"} {
		b := []byte(q)
		for i := 0; i <= len(b); i++ {
			collect := func(fn ragel.TokenReducer) ragel.TokenRegisters {
				s, e := ragel.NewSyntaxState(ragel.SyntaxOptions{Languages: ragel.SyntaxTokens, Field: ragel.FieldJSONString}, nil)
				if e != nil {
					t.Fatal(e)
				}
				s.SetTokenReducer(fn)
				s.Push(b[:i])
				s.Push(b[i:])
				s.Finish()
				return *s.FieldReduction()
			}
			v, a := collect(reduceArgument), collect(reduceHistoryURL)
			a[argFacts] &= (1 << historyShift) - 1
			if v != a {
				t.Fatalf("path state changed at %d on %q", i, q)
			}
		}
	}
}
