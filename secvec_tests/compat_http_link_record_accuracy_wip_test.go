//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/secvec"
	"strings"
	"testing"
)

func TestScreenInertLinkRecord(t *testing.T) {
	f, cfg, w := screenWorker(t)
	const prefix = "GET /list HTTP/1.1\r\nHost: example.test\r\n"
	const ref = "Referer: https://example.test/page\r\n"
	const action = "functiononclick(event){javascript:void(0);}"
	record := testLinkRecord("https://example.test/docs/page-1.html", "Load more", action)
	const pair = "Cookie: s_sq="
	run := func(x string) secvec.HTTPFilterResult {
		t.Helper()
		r, err := f.ScreenInto([]byte(prefix+x+"\r\n\r\n"), cfg, nil, w)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := run(ref + pair + record)
	if r.Alert || r.Review || r.Incomplete || !r.BaseAlert || r.Resolution != secvec.HTTPResolvedInertLink || r.Attribution != (secvec.HTTPAttribution{}) {
		t.Fatal("unresolved click", r.BaseAlert, r.Alert, r.Review, r.Incomplete, r.Resolution, r.Signals)
	}
	for i, v := range []string{
		pair + record, ref + "Cookie: destination=" + record, ref + "X-Data: " + record, ref + pair + record + "; s_sq=one", ref + pair + "one; s_sq=" + record,
		ref + pair + testLinkRecord("Home", "Start", action+"extra"),
		ref + pair + record + "; second=" + record,
	} {
		r = run(v)
		if r.Resolution&secvec.HTTPResolvedInertLink != 0 || r.BaseAlert && !r.Alert && !r.Review {
			t.Fatal("wrong context or additional cue resolved", i, r.BaseAlert, r.Alert, r.Review, r.Resolution, r.Signals)
		}
	}
	r, err := f.ScreenInto([]byte("GET /list?item=key%00more HTTP/1.1\r\nHost: example.test\r\n"+ref+pair+record+"\r\n\r\n"), cfg, nil, w)
	if err != nil || !r.Alert || r.Signals&secvec.HTTPEncodedNUL == 0 || r.Resolution != 0 {
		t.Fatal("lost independent evidence")
	}
	cfg.Limits.MaxBytes = len(prefix+ref+pair) + 80
	if r = run(ref + pair + record); !r.Incomplete || r.Resolution != 0 || !r.Alert && !r.Review {
		t.Fatal("incomplete click")
	}
}

func TestIsolatedConstantAndRankedScalar(t *testing.T) {
	f, cfg, w := screenWorker(t)
	const lead = "label=w.&v=blue&a=1&color=yellow&v2=375&"
	const ref = "Referer: https://example.test/page\r\n"
	const link = "href=javascript%3A%3B"
	run := func(q, page string) secvec.HTTPFilterResult {
		t.Helper()
		wire := "GET /feed?" + q + " HTTP/1.1\r\nHost: example.test\r\n" + page + "\r\n"
		r, err := f.ScreenInto([]byte(wire), cfg, nil, w)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	got := run(lead+link, ref)
	if !got.BaseAlert || got.Alert || got.Review || got.Incomplete || got.Resolution != secvec.HTTPResolvedInertLink ||
		got.Attribution != (secvec.HTTPAttribution{}) {
		t.Fatal("unconfirmed request with one isolated constant", got)
	}
	for _, tc := range []struct{ params, page string }{
		{lead + link, ""},
		{lead + "next=javascript%3A%3B", ref},
		{lead + link + "&href=two", ref},
		{lead + link + "&x=javascript%3A%3B", ref},
		{lead + link + "change()", ref},
		{lead + "href=javascript%253A%253B", ref},
		{lead + link + "&x=data%00more", ref},
	} {
		r := run(tc.params, tc.page)
		if r.Resolution&secvec.HTTPResolvedInertLink != 0 || r.BaseAlert && !r.Alert && !r.Review {
			t.Errorf("independent or incomplete cue resolved %q: %+v", tc.params, r)
		}
	}
}

func TestScreenClickCaption(t *testing.T) {
	filter, cfg, w := screenWorker(t)
	const prefix = "GET /catalog HTTP/1.1\r\nHost: example.test\r\n"
	const page = "Referer: https://example.test/help\r\n"
	const title = "Select a color"
	const cookie = "Cookie: s_sq="
	build := func(title, repeated, link, action string) string {
		q := "&c.&a.&activitymap.&page=" + escapeRecord(title) + "&link=" + escapeRecord(link) + "&region=actions&pageidtype=1&.activitymap&.a&.c&pid=" +
			escapeRecord(repeated) + "&pidt=1&oid=" + escapeRecord(action) + "&ot=A"
		return escapeRecord("suite=" + escapeRecord(q))
	}
	const action = "javascript:void(0);"
	value := build(title, title, "Next page", action)
	wire := func(h string) []byte { return []byte(prefix + h + "\r\n\r\n") }
	for _, v := range []string{value, build("Help", "Help", "Check terms and conditions", action)} {
		raw := wire(page + cookie + v)
		got, err := filter.ScreenInto(raw, cfg, nil, w)
		if err != nil || got.Alert || got.Review || got.Incomplete || !got.BaseAlert || got.Resolution != secvec.HTTPResolvedInertLink || got.Attribution != (secvec.HTTPAttribution{}) {
			t.Errorf("caption alert=%t base=%t review=%t resolution=%d err=%v", got.Alert, got.BaseAlert, got.Review, got.Resolution, err)
		}
		if legacy, err := filter.FilterInto(raw, cfg, nil, w); err != nil || legacy.Resolution != 0 || !legacy.BaseAlert {
			t.Error("legacy filter changed", err)
		}
	}
	for n, h := range []string{
		cookie + value, page + "Cookie: next=" + value, page + cookie + value + "; s_sq=copy",
		page + cookie + build(title, "Select a Color", "Next page", action),
		page + cookie + build(title, title+" page", "Next page", action),
		page + cookie + build("Select color from products", "Select color from products", "Next page", action),
		page + cookie + build(title, title, "Next page", "javascript:next()"),
		page + cookie + build(title, title, "Next page", "functiononclick(event){javascript:void(0);}"),
		page + cookie + value + "%00", page + cookie + value + "; other=" + value,
		page + cookie + strings.Replace(value, "%2526", "%26", 1),
	} {
		got, err := filter.ScreenInto(wire(h), cfg, nil, w)
		if err != nil || got.Resolution&secvec.HTTPResolvedInertLink != 0 || got.BaseAlert && !got.Alert && !got.Review {
			t.Errorf("unbound click %d base=%t alert=%t review=%t resolution=%d err=%v", n, got.BaseAlert, got.Alert, got.Review, got.Resolution, err)
		}
	}
	cfg.Limits.MaxBytes = len(prefix+page+cookie) + 32
	if got, err := filter.ScreenInto(wire(page+cookie+value), cfg, nil, w); err != nil || !got.Incomplete || got.Resolution != 0 {
		t.Error("partial click record", err)
	}
}
