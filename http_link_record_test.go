//go:build minirehs_regions

package secvec

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func escapeRecord(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

func testLinkRecord(page, link, action string) string {
	q := "&c.&a.&activitymap.&page=" + escapeRecord(page) + "&link=" + escapeRecord(link) + "&region=main&.activitymap&.a&.c&pid=" + escapeRecord(page) + "&oid=" + escapeRecord(action) + "&oidt=2&ot=BUTTON"
	return escapeRecord("example=" + escapeRecord(q))
}

func TestInertLinkRecord(t *testing.T) {
	const action = "functiononclick(event){javascript:void(0);}"
	record := testLinkRecord("https://example.test/docs/page-1.html", "Load more", action)
	trail := testLinkRecord("Readers' Books > Fiction", "Page two", "javascript:;")
	e := getRulesEngine()
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		check := func(s string, want bool) {
			t.Helper()
			if _, err := p.ScanStream([]byte(s), 0, summaryStreamOptions(e, len(s)), sc); err != nil {
				t.Fatal(err)
			}
			if sc.TrackHasFlag(ragel.TrackRaw, e.flags.inertLinkRecord) != want {
				t.Fatalf("unexpected recognition %t for %s", !want, s)
			}
			if sc.TrackHasFlag(ragel.TrackDecoded, e.flags.inertLinkRecord) {
				t.Fatal("accepted wrong encoding level")
			}
		}
		check(record, true)
		check(trail, true)
		check(testLinkRecord("/docs/faq", "Read more", "javascript: void(0);"), true)
		check(strings.Repeat("p", 57)+record, true)
		for _, s := range []string{
			record + "?", record[:len(record)-1], record + record, record + "%2526oid%253d1", record + "%00",
			strings.Repeat("p", 58) + record, "x!" + record, "9" + record, record[7:],
			strings.Replace(record, "%2526", "%26", 1), strings.Replace(record, "%253D", "%25253D", 1), strings.Replace(record, "%25253A", "%253A", 1),
			strings.Replace(record, "oidt", "oid", 1), escapeRecord(record),
			testLinkRecord("https://a:b@example.test/docs", "Read", action),
			testLinkRecord("Name", "Read&next=1", action),
			testLinkRecord("Name", "Read", action+"extra"),
			testLinkRecord("Name", "Read", "javascript:VOID(0);"),
			testLinkRecord("Name", "Read", "javascript:thing();"),
			testLinkRecord("Name", "Read", "functiononclick(event){javascript:state=1}"),
			testLinkRecord("Name", "Read", "javascript:void(1);"),
			testLinkRecord("Name", "Read", "javascript:void(0);javascript:;"),
			testLinkRecord("Name%20", "Read", "javascript:;"),
		} {
			check(s, false)
		}
		check(record, true)
	}
}

func TestScreenInertLinkRecord(t *testing.T) {
	f, cfg, w := screenWorker(t)
	const prefix = "GET /list HTTP/1.1\r\nHost: example.test\r\n"
	const ref = "Referer: https://example.test/page\r\n"
	const action = "functiononclick(event){javascript:void(0);}"
	record := testLinkRecord("https://example.test/docs/page-1.html", "Load more", action)
	const pair = "Cookie: s_sq="
	run := func(x string) HTTPFilterResult {
		t.Helper()
		r, err := f.ScreenInto([]byte(prefix+x+"\r\n\r\n"), cfg, nil, w)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := run(ref + pair + record)
	if r.Alert || r.Review || r.Incomplete || !r.BaseAlert || r.Resolution != HTTPResolvedInertLink || r.Attribution != (HTTPAttribution{}) {
		t.Fatal("unresolved click", r.BaseAlert, r.Alert, r.Review, r.Incomplete, r.Resolution, r.Signals)
	}
	for i, v := range []string{
		pair + record, ref + "Cookie: destination=" + record, ref + "X-Data: " + record, ref + pair + record + "; s_sq=one", ref + pair + "one; s_sq=" + record,
		ref + pair + testLinkRecord("Home", "Start", action+"extra"),
		ref + pair + record + "; second=" + record,
	} {
		r = run(v)
		if r.Resolution&HTTPResolvedInertLink != 0 || r.BaseAlert && !r.Alert && !r.Review {
			t.Fatal("wrong context or additional cue resolved", i, r.BaseAlert, r.Alert, r.Review, r.Resolution, r.Signals)
		}
	}
	r, err := f.ScreenInto([]byte("GET /list?item=key%00more HTTP/1.1\r\nHost: example.test\r\n"+ref+pair+record+"\r\n\r\n"), cfg, nil, w)
	if err != nil || !r.Alert || r.Signals&HTTPEncodedNUL == 0 || r.Resolution != 0 {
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
	run := func(q, page string) HTTPFilterResult {
		t.Helper()
		wire := "GET /feed?" + q + " HTTP/1.1\r\nHost: example.test\r\n" + page + "\r\n"
		r, err := f.ScreenInto([]byte(wire), cfg, nil, w)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	got := run(lead+link, ref)
	if !got.BaseAlert || got.Alert || got.Review || got.Incomplete || got.Resolution != HTTPResolvedInertLink ||
		got.Attribution != (HTTPAttribution{}) {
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
		if r.Resolution&HTTPResolvedInertLink != 0 || r.BaseAlert && !r.Alert && !r.Review {
			t.Errorf("independent or incomplete cue resolved %q: %+v", tc.params, r)
		}
	}
}

func FuzzInertLinkRecord(f *testing.F) {
	const action = "functiononclick(event){javascript:void(0);}"
	for _, a := range []string{action, "javascript:;", "javascript:void(0)", "javascript:next()"} {
		f.Add(testLinkRecord("Home", "Start", a))
	}
	e := getRulesEngine()
	sc, err := e.prog.NewScratch()
	if err != nil {
		f.Fatal(err)
	}
	defer sc.Close()
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 4096 {
			return
		}
		if _, err := e.prog.ScanStream([]byte(s), 0, summaryStreamOptions(e, len(s)), sc); err != nil {
			t.Fatal(err)
		}
		if !sc.TrackHasFlag(ragel.TrackRaw, e.flags.inertLinkRecord) {
			return
		}
		unesc := func(v string) string {
			t.Helper()
			r, err := url.QueryUnescape(v)
			if err != nil {
				t.Fatal(err)
			}
			return r
		}
		first, inner, ok := strings.Cut(unesc(s), "=")
		if !ok || len(first) < 1 || len(first) > 64 || strings.Contains(inner, "=") {
			t.Fatal("outer delimiter")
		}
		params, err := url.ParseQuery(unesc(inner))
		if err != nil {
			t.Fatal(err)
		}
		var target string
		seen := map[string]bool{}
		for k, vs := range params {
			k = strings.ToLower(k)
			if seen[k] || len(vs) != 1 {
				t.Fatal("ambiguous key")
			}
			seen[k] = true
			if k == "oid" {
				target = vs[0]
			} else if strings.ContainsAny(vs[0], "&=%();{}\\") {
				t.Fatal("active text outside link")
			}
		}
		if len(target) > len(action)+1 || !seen["page"] || !seen["pid"] || !seen["region"] || !seen["ot"] {
			t.Fatal("missing field")
		}
		if v, ok := strings.CutPrefix(target, "functiononclick(event){"); ok {
			var closed bool
			target, closed = strings.CutSuffix(v, "}")
			if !closed {
				t.Fatal("unclosed function")
			}
		}
		scheme, constant, ok := strings.Cut(target, ":")
		if !ok || !strings.EqualFold(scheme, "javascript") {
			t.Fatal("scheme")
		}
		switch constant {
		case ";", "void(0)", "void(0);", " void(0)", " void(0);":
		default:
			t.Fatal("non-constant link")
		}
	})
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
		if err != nil || got.Alert || got.Review || got.Incomplete || !got.BaseAlert || got.Resolution != HTTPResolvedInertLink || got.Attribution != (HTTPAttribution{}) {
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
		if err != nil || got.Resolution&HTTPResolvedInertLink != 0 || got.BaseAlert && !got.Alert && !got.Review {
			t.Errorf("unbound click %d base=%t alert=%t review=%t resolution=%d err=%v", n, got.BaseAlert, got.Alert, got.Review, got.Resolution, err)
		}
	}
	cfg.Limits.MaxBytes = len(prefix+page+cookie) + 32
	if got, err := filter.ScreenInto(wire(page+cookie+value), cfg, nil, w); err != nil || !got.Incomplete || got.Resolution != 0 {
		t.Error("partial click record", err)
	}
}
