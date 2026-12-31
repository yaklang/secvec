//go:build minirehs_regions

package secvec

import (
	"fmt"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans"
)

func historyBody(crumb, span string) string {
	return `{"sent_at":"2026-01-01T12:00:00.000Z"}` + "\n" + `{"type":"transaction"}` + "\n" + `{"breadcrumbs":[` + crumb + `],"spans":[` + span + `],"type":"transaction"}`
}

func historyRequest(body string) []byte {
	return []byte(fmt.Sprintf("POST /history HTTP/1.1\r\nHost: inbox.example.test\r\nReferer: https://shop.example.test/\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s", len(body), body))
}

// A high request score is still routed through the review model.
func TestHistoryHighRequest(t *testing.T) {
	if _, err := DefaultHTTPFilter(); err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	w := new(HTTPRegionWorkspace)
	t.Cleanup(func() { w.Close() })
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

// The recorded path subscription must expose the argument fields
// separately from history metadata. A zeroed, unavailable pair cannot
// establish preservation of the ordinary argument reduction.
func TestRecordedPathPreservesArguments(t *testing.T) {
	plan, err := recordedProjectionPlan()
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"//store.example.test/products/53", "//store.example.test/catalog/../bin/config", "//store.example.test/a?x=u,v&y=cat/id", "//store.example.test/a?x=%24", "//store.example.test/one/two(0)"} {
		body := fmt.Sprintf("{\"breadcrumbs\":[{\"data\":{\"url\":%q}}]}", q)
		request := fmt.Sprintf("POST /history HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		b := []byte(request)
		start := strings.Index(request, q)
		var fs ragel.FlowCursor
		var whole ragel.ViewFacts
		// Standalone lexical recognition has no HTTP grammar, source roles,
		// history matcher or JSON chunk boundaries.
		plain := fieldplan.OperandPhrases().Start()
		ordinary := plain.Feed([]byte(q), true)
		if ordinary.Status != 0 {
			t.Fatal("unavailable standalone argument")
		}

		for i := 0; i <= len(q); i++ {
			var result reportProjection
			err := fs.Reset(plan, plans.FlowRequest, 0, &result)
			if err != nil {
				t.Fatal(err)
			}
			split := start + i
			if n, err := fs.Feed(b[:split], false); err != nil || n != split {
				t.Fatalf("first chunk %d/%d: %v", n, split, err)
			}
			if n, err := fs.Feed(b[split:], true); err != nil || n != len(b)-split {
				t.Fatalf("last chunk %d/%d: %v", n, len(b)-split, err)
			}
			count := result.observed
			if count != 1 || result.start != start || result.end != start+len(q) || !fs.Done() || fs.Status() != 0 || fs.Stats().Dropped != 0 {
				t.Fatalf("JSON argument at split %d: count=%d span=%d..%d want=%d..%d", i, count, result.start, result.end, start, start+len(q))
			}
			v := result.facts
			if !result.known || !result.matched || v.Bytes != len(q) || v.Mask != ragel.BuildByteSetMask(q) {
				t.Fatalf("unobserved argument at %d on %q", i, q)
			}
			if i == 0 {
				whole = v
			} else if v != whole {
				t.Fatalf("ordinary argument changed at %d on %q", i, q)
			}
			if result.argument != ordinary {
				t.Fatalf("path state changed at %d on %q", i, q)
			}
		}
	}
}
