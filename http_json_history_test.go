//go:build minirehs_regions

package secvec

import (
	"fmt"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

const recordedCrumb = `{"category":"xhr","type":"http","data":{"method":"GET","url":"//assets.example.test/products/lookup?size=m&list=15,18","status_code":200},"timestamp":1700000000.5}`
const recordedSpan = `{"op":"http.client","data":{"type":"xhr","url":"//assets.example.test/products/lookup?size=m&path=unit/a"},"timestamp":1700000000.5,"status":"ok","start_timestamp":1699999999.1}`

func historyBody(crumb, span string) string {
	return `{"sent_at":"2026-01-01T12:00:00.000Z"}` + "\n" + `{"type":"transaction"}` + "\n" + `{"breadcrumbs":[` + crumb + `],"spans":[` + span + `],"type":"transaction"}`
}

func historyRequest(body string) []byte {
	return []byte(fmt.Sprintf("POST /history HTTP/1.1\r\nHost: inbox.example.test\r\nReferer: https://shop.example.test/\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s", len(body), body))
}

func TestHistoryOperations(t *testing.T) {
	f, cfg, w := screenWorker(t)
	d, e := DefaultHTTPDetector()
	if e != nil {
		t.Fatal(e)
	}
	for _, opt := range []HTTPStructureOptions{{}, {Mode: HTTPStructureAdaptive}, {Mode: HTTPStructureAll}, {Mode: HTTPStructureAll, Track: ragel.SyntaxOptions{Languages: ragel.SyntaxSQL, MaxTokens: 2}}, {}} {
		if e := w.SetStructureOptions(opt); e != nil {
			t.Fatal(e)
		}
		for _, body := range []string{
			historyBody(recordedCrumb, recordedSpan),
			historyBody(recordedCrumb, ""), historyBody("", recordedSpan),
			historyBody(recordedCrumb+","+recordedCrumb, recordedSpan),
		} {
			req := historyRequest(body)
			r, e := d.DetectInto(req, cfg, nil, w)
			if e != nil || !r.BaseAlert || r.Alert || r.Review || r.Incomplete || r.Attribution != (HTTPAttribution{}) || r.Resolution != HTTPResolvedMetadata || r.Outcome != HTTPReviewNotNeeded {
				t.Fatalf("mode=%d bytes=%d base=%v alert=%v review=%v incomplete=%v resolution=%v scored=%d err=%v", opt.Mode, len(body), r.BaseAlert, r.Alert, r.Review, r.Incomplete, r.Resolution, r.ScoredValues, e)
			}
			legacy, e := f.FilterInto(req, cfg, nil, w)
			if e != nil || legacy.Resolution != 0 {
				t.Fatal("unexpected legacy resolution", e)
			}
		}
	}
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

func TestHistoryOperationIsolation(t *testing.T) {
	f, cfg, w := screenWorker(t)
	valid := historyBody(recordedCrumb, recordedSpan)
	check := func(req []byte, cfg HTTPMultiConfig) {
		t.Helper()
		r, err := f.ScreenInto(req, cfg, nil, w)
		if err != nil || r.Resolution != 0 {
			t.Fatalf("unverified operation: %v %v (%d bytes)", err, r.Resolution, len(req))
		}
	}
	for _, sub := range [][2]string{
		{"2026-01-01", "2026-02-31"}, {"12:00:00", "12:70:00"}, {"00.000Z", "00.0000000001Z"},
		{"1700000000.5", "0"}, {"1699999999.1", "1700000000.500000001"},
		{"1699999999.1", "1e100"}, {"1699999999.1", `"1699999999.1"`},
		{`"sent_at"`, `"other"`}, {`"type":"transaction"`, `"type":"event"`},
		{`"sent_at"`, `"sent_at":null,"sent_at"`}, {`"breadcrumbs"`, `"breadcrumbs":[],"breadcrumbs"`},
		{`"spans"`, `"span"`}, {`"url"`, `"url":null,"url"`},
		{`"url"`, `"u\u0072l":"one","url"`}, {`"timestamp"`, `"start"`},
		{`"method":"GET"`, `"method":null`}, {`"status_code":200`, `"status_code":"200"`},
		{`"status_code":200`, `"status_code":0`}, {`"http.client"`, `"other"`},
		{`"ok"`, `"cancelled"`}, {`"xhr"`, `"ui"`}, {`"data"`, `"data":{},"data"`},
		{`"data"`, `"details"`}, {`"type":"http"`, `"type":"other"`},
		{`"url"`, `"other"`}, {`"method":"GET",`, `"method":"GET"}},{"timestamp":1,"type":"http","category":"xhr","data":{`},
		{"list=15,18", "list=15,,18"}, {"list=15,18", "list=15%2c18"}, {"unit/a", "unit/../a"},
		{"unit/a", "unit//a"}, {"/products/", "/products//"}, {"assets.example.test", "user@assets.example.test"},
	} {
		b := strings.Replace(valid, sub[0], sub[1], 1)
		if b == valid {
			t.Fatal(sub)
		}
		check(historyRequest(b), cfg)
	}
	for _, body := range []string{valid + "\n{}", valid + "\nextra", valid[:len(valid)-1], strings.Replace(valid, "\n", "\ntext\n", 1)} {
		check(historyRequest(body), cfg)
	}
	req := historyRequest(valid)
	check([]byte(strings.Replace(string(req), "Referer:", "X-Page:", 1)), cfg)
	check([]byte(strings.Replace(string(req), "text/plain", "text/html", 1)), cfg)
	check([]byte(strings.Replace(string(req), "/history ", "/history?dest=//other.example.test/products ", 1)), cfg)
	few := cfg
	few.Selection.MinK, few.Selection.MaxK = 1, 1
	check(req, few)
	few = cfg
	few.DisableWindows = true
	check(req, few)
	few = cfg
	few.Limits.MaxBytes = 64
	check(req, few)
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

func TestPassiveLinksKeepTheirFieldRole(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		target string
		alert  bool
	}{
		{"/catalog?banner=//cdn.example.test/media&lang=en", false},
		{"/articles/metadata?cover=%2F%2Fcdn.example.test%2Fimages%2Fpreview", false},
		{"/settings?caption=//news.example.test/archive", false},
		{"/assets/widget.js?ver=//cdn.example.test/release", false},
		{"/assets/widget.css?Version=%2F%2Fcdn.example.test%2Frelease", false},
		{"/assets/widget.js?next=//cdn.example.test/release", true},
		{"/catalog?next=//cdn.example.test/media&lang=en", true},
		{"/redirect?url=//cdn.example.test/media", true},
	} {
		raw := []byte("GET " + tc.target + " HTTP/1.1\r\nHost: store.test\r\n\r\n")
		if r, err := d.DetectInto(raw, cfg, nil, w); err != nil || r.Alert != tc.alert {
			t.Errorf("%s: alert=%v want=%v behavior=%d err=%v", tc.target, r.Alert, tc.alert, r.Evidence.Kind, err)
		}
	}
}
