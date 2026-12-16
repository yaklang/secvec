//go:build minirehs_regions

package secvec

import (
	"fmt"
	"strings"
	"testing"
)

const (
	timingHeaders = "POST /collect HTTP/1.1\r\nHost: collector.example.test\r\nOrigin: https://app.example.test\r\n" +
		"Referer: https://app.example.test/\r\nUser-Agent: Mozilla/5.0\r\nSec-Fetch-Mode: cors\r\n"
	timingPairs = "z=1&dm=app.example.test&si=12345678-1234-4abc-bdef-0123456789ab&ss=kccb6t7k&sl=17&tt=abc&bcn=//t.metrics.test/&obo=1"
)

func timingWire(pairs string) string {
	return "&quot;" + strings.ReplaceAll(pairs, "&", "&amp;") + "&quot;"
}

func timingJSON() string {
	return `{"page":{"f.13":"bC9oYXRzKyc=","f.14":"v2.0","f.15":"alfa%20beta","cp.RT":"` + timingWire(timingPairs) + `"}}`
}

func timingRequest(headers, body string, multipart bool) []byte {
	media := "application/json"
	if multipart {
		media = "multipart/form-data; boundary=demo"
		body = "--demo\r\nContent-Disposition: form-data; name=\"metrics\"\r\n\r\n" + body + "\r\n--demo--\r\n"
	}
	return []byte(fmt.Sprintf("%sContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", headers, media, len(body), body))
}

func TestTimingRecordGrammar(t *testing.T) {
	origin := []byte("app.example.test")
	verify := func(pairs, raw string) bool {
		return timingRecord([]byte(`"`+pairs+`"`), raw, origin)
	}
	for _, pairs := range []string{timingPairs, strings.TrimSuffix(timingPairs, "&obo=1"), timingPairs + "&cl=ab&nu=12&ld=0"} {
		if !verify(pairs, timingWire(pairs)) {
			t.Fatal("valid counter set rejected")
		}
	}
	for _, sub := range [][2]string{
		{"z=1", "z=2"}, {"z=1&", ""}, {"ss=", "x="}, {"&sl=17", ""}, {"tt=abc", "tt="},
		{"abc", "a%20b"}, {"abc", "abcdefghijklmn"}, {"obo=1", "tt=1"}, {"obo=1", "obo=1&"},
		{"app.example", "web.example"}, {"12345678-", "123-"}, {"//t.", "//user@t."},
		{"t.metrics.test/", "t.metrics.test:443/"}, {"t.metrics.test/", "t.metrics.test/path/"},
		{"t.metrics.test", "127.0.0.1"}, {"t.metrics.test", "bad..test"},
	} {
		pairs := strings.Replace(timingPairs, sub[0], sub[1], 1)
		if verify(pairs, timingWire(pairs)) {
			t.Errorf("accepted invalid pair change %q", sub)
		}
	}
	for _, sub := range [][2]string{{"&amp;", "&#38;"}, {"&quot;", "&#x22;"}, {"&amp;", "&"}} {
		if verify(timingPairs, strings.Replace(timingWire(timingPairs), sub[0], sub[1], 1)) {
			t.Error("accepted a different wire representation", sub)
		}
	}
}

func TestTimingReportScreen(t *testing.T) {
	f, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, multipart := range []bool{false, true} {
		req := timingRequest(timingHeaders, timingJSON(), multipart)
		got, err := d.DetectInto(req, cfg, nil, w)
		if err != nil || !got.BaseAlert || got.Incomplete || got.Alert || got.Review || got.Resolution != HTTPResolvedMetadata ||
			got.Outcome != HTTPReviewNotNeeded || got.Attribution != (HTTPAttribution{}) || w.budget.timingHost != nil {
			t.Fatalf("multipart=%v base=%v alert=%v review=%v resolution=%v incomplete=%v err=%v", multipart, got.BaseAlert, got.Alert, got.Review, got.Resolution, got.Incomplete, err)
		}
		// Changing only the corroborating header must leave the cue pending.
		other := strings.Replace(timingHeaders, "Referer: https://app.", "Referer: https://web.", 1)
		r, err := f.ScreenInto(timingRequest(other, timingJSON(), multipart), cfg, nil, w)
		if err != nil || !r.BaseAlert || r.Alert || !r.Review || r.Resolution != 0 || r.Incomplete {
			t.Fatalf("mismatched page origin: base=%v review=%v resolution=%v err=%v", r.BaseAlert, r.Review, r.Resolution, err)
		}
		if old, err := f.FilterInto(req, cfg, nil, w); err != nil || old.Resolution != 0 {
			t.Fatal("changed legacy filter", err)
		}
	}
}

func TestTimingReportIsolation(t *testing.T) {
	f, cfg, w := screenWorker(t)
	check := func(headers, body string) {
		t.Helper()
		r, err := f.ScreenInto(timingRequest(headers, body, false), cfg, nil, w)
		if err != nil || r.Resolution != 0 || r.BaseAlert && !r.Alert && !r.Review {
			t.Errorf("unverified record resolved: base=%v resolution=%v err=%v", r.BaseAlert, r.Resolution, err)
		}
	}
	body := timingJSON()
	for _, add := range []string{"Origin: https://app.example.test\r\n", "Referer: https://app.example.test/\r\n",
		"Sec-Fetch-Mode: cors\r\n", "User-Agent: Mozilla/5.0\r\n"} {
		check(timingHeaders+add, body)
	}
	check(strings.Replace(timingHeaders, "Referer:", "Other:", 1), body)
	check(strings.ReplaceAll(timingHeaders, "https:", "http:"), body)
	check(strings.Replace(timingHeaders, "cors", "same-origin", 1), body)
	check(timingHeaders, "["+body[8:len(body)-1]+"]")
	for _, sub := range [][2]string{
		{"cp.RT", "other"}, {`"cp.RT"`, `"CP.rt":null,"cp.RT"`},
		{`"cp.RT"`, `"cp.\u0052T":"","cp.RT"`}, {`}}`, `,"cp.RT":null}}`},
		{"dm=app", "dm=web"}, {"&amp;", "&#38;"}, {"obo=1", "z=1"}, {"ss=kccb6t7k", "ss=%20"},
		{"t.metrics.test/", "t.metrics.test/path/"}, {"alfa%20beta", "alfa%01beta"},
	} {
		check(timingHeaders, strings.Replace(body, sub[0], sub[1], 1))
	}
	req := timingRequest(timingHeaders, body, false)
	short := cfg
	short.Limits.MaxBytes = 64
	if r, err := f.ScreenInto(req, short, nil, w); err != nil || !r.Incomplete || r.Resolution != 0 {
		t.Fatal("payload gap resolved", err)
	}
	sibling := strings.Replace(body, `}}`, `,"ref":"a.oastify.com"}}`, 1)
	if r, err := f.ScreenInto(timingRequest(timingHeaders, sibling, false), cfg, nil, w); err != nil ||
		!r.Alert || r.Resolution != 0 || r.Attribution.Source != HTTPAlertBehavior {
		t.Fatal("lost independent field evidence", err)
	}
}
