//go:build minirehs_regions

package secvec_tests

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/vecplan"
)

func TestPublishedRead(t *testing.T) {
	f, cfg, w := screenWorker(t)
	const path = "/reports.json"
	const query = "sql=select%20%2A%20from%20Books"
	const request = "GET " + path + "?" + query + " HTTP/1.1\r\nHost: public.example\r\n\r\n"
	reads := []secvec.HTTPPublishedRead{{path, "sql", "Books"}}
	var empty *secvec.HTTPProfile
	p, err := empty.WithPublishedReads(reads...)
	if err != nil {
		t.Fatal(err)
	}
	reads[0].Path = "/changed"
	other, err := p.WithPublishedReads(reads...)
	if err != nil {
		t.Fatal(err)
	}
	off, err := p.WithPublishedReads()
	if err != nil {
		t.Fatal(err)
	}
	check := func(wire string, p *secvec.HTTPProfile, want bool) {
		t.Helper()
		a, err := f.ScreenInto([]byte(wire), cfg, p, w)
		if err != nil {
			t.Fatal(err)
		}
		if want {
			if !a.BaseAlert || a.Incomplete || a.Alert || a.Review || a.Resolution != secvec.HTTPResolvedReportQuery {
				t.Errorf("expected published read for %q: base %v alert %v review %v resolution %d incomplete %v flags %d cues %+v", wire, a.BaseAlert, a.Alert, a.Review, a.Resolution, a.Incomplete, a.Signals, a.Evidence)
			}
			return
		}
		b, err := f.ScreenInto([]byte(wire), cfg, nil, w)
		if err != nil || a.Resolution != b.Resolution || a.Alert != b.Alert || a.BaseAlert != b.BaseAlert || a.Incomplete != b.Incomplete || a.Review != b.Review || a.Signals != b.Signals || a.Attribution != b.Attribution {
			t.Errorf("unrelated request changed %q: %d vs %d (err %v)", wire, a.Resolution, b.Resolution, err)
		}
	}
	for _, unconfigured := range []*secvec.HTTPProfile{empty, other, off} {
		a, e := f.ScreenInto([]byte(request), cfg, unconfigured, w)
		if e != nil || !a.Alert || a.Resolution != 0 {
			t.Fatalf("unexpected default disposition: %v %v %d", e, a.Alert, a.Resolution)
		}
	}
	check(request, p, true)
	check(strings.Replace(request, "select", "SeLeCt", 1), p, true)
	check(strings.Replace(request, "Books", "B%6Foks", 1), p, false)
	for _, pair := range [][2]string{
		{"GET", "POST"}, {"GET", "get"}, {"GET /", "GET  /"}, {"GET /", "GET http://public.example/"}, {"HTTP/1.1", "HTTP/1.0"},
		{path, path + "/"}, {path, "/reports.JSON"}, {path, "//reports.json"}, {path, "/reports%2Ejson"},
		{"sql=", "SQL="}, {"sql=", "s%71l="}, {"Books", "books"}, {"Books", "Books2"},
		{"%20", "+"}, {"%20", "%2520"}, {"%2A", "%2A%20%2F%2A%2A%2F"},
		{query, query + "&"}, {query, "&" + query}, {query, query + "&" + query}, {query, "x=1&" + query}, {query, query + "&x=a%00b"},
		{"Host:", "X-HTTP-Method-Override: PUT\r\nHost:"}, {"Host:", "X-Rewrite-URL: /admin\r\nHost:"},
		{"Host:", "Cookie: x=a%00b\r\nHost:"}, {"Host:", "Host: b.example\r\nHost:"},
		{"Host: public.example\r\n", ""}, {"Host: public.example\r\n", "Host: public.example\r\nContent-Length: 1\r\n"},
	} {
		check(strings.Replace(request, pair[0], pair[1], 1), p, false)
	}
	for _, suffix := range []string{"%00", "%20", ";", "%3B", "%20--", "%20where%20active", "%20JOIN%20x", "%2Cmore", "%23", "%2Emore"} {
		check(strings.Replace(request, query, query+suffix, 1), p, false)
	}
	check(request+"x", p, false)
	a, err := f.FilterInto([]byte(request), cfg, p, w)
	if err != nil || a.Resolution != 0 {
		t.Fatal("legacy filter used catalog")
	}
	cfg.Limits.MaxBytes = 8
	check(request, p, false)
}

func TestPublishedReadConfiguration(t *testing.T) {
	for _, bad := range []secvec.HTTPPublishedRead{
		{"", "sql", "Items"}, {"not-a-path", "sql", "Items"}, {"/shop//public", "sql", "Items"}, {"/./", "sql", "Items"}, {"/../shop", "sql", "Items"}, {"/shop?draft", "sql", "Items"},
		{"/shop", "price=", "Items"}, {"/shop", "", "Items"}, {"/shop", "sql", ""}, {"/shop", "sql", "1"}, {"/*", "sql", "*"},
		{"/shop", "sql", "x WHERE 1"}, {"/shop", "sql", "PG_Class"}, {"/shop", "sql", "sqlite_master"}, {"/shop", "sql", "user.log"}, {"/shop", "sql", strings.Repeat("x", 64)},
	} {
		if p, err := (*secvec.HTTPProfile)(nil).WithPublishedReads(bad); p != nil || err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

func TestPublishedReadProfileIsolation(t *testing.T) {
	f, cfg, w := screenWorker(t)
	const request = "GET /reports.json?sql=select%20%2A%20from%20Books HTTP/1.1\r\nHost: public.example\r\n\r\n"
	entry := secvec.HTTPPublishedRead{"/reports.json", "sql", "Books"}
	for _, trusted := range []string{request, "GET /other?name=John HTTP/1.1\r\nHost: public.example\r\n\r\n"} {
		b, err := secvec.NewHTTPProfileBuilder(8, 8, 1)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.ObserveTrusted([]byte(trusted), cfg, w); err != nil {
			t.Fatal(err)
		}
		p, err := b.Freeze()
		if err != nil {
			t.Fatal(err)
		}
		audit, err := p.AuditClosedService()
		if err != nil {
			t.Fatal(err)
		}
		catalog, err := audit.WithPublishedReads(entry)
		if err != nil {
			t.Fatal(err)
		}
		original, err := f.ScreenInto([]byte(request), cfg, audit, w)
		if err != nil || !original.Alert || original.Resolution != 0 {
			t.Fatal("pass learned from traffic", err)
		}
		resolved, err := f.ScreenInto([]byte(request), cfg, catalog, w)
		if err != nil || resolved.PolicyViolation != original.PolicyViolation || resolved.Incomplete {
			t.Fatal("catalog changed coverage or policy", err)
		}
		if trusted == request {
			if resolved.Alert || resolved.Review || resolved.Resolution != secvec.HTTPResolvedReportQuery {
				t.Fatal("declared report was not resolved")
			}
		} else if resolved.PolicyViolation == 0 || !resolved.Alert || resolved.Resolution != 0 {
			t.Fatal("contract conflict was discarded")
		}
	}
}

func FuzzPublishedRead(f *testing.F) {
	filter, err := secvec.DefaultHTTPFilter()
	if err != nil {
		f.Fatal(err)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		f.Fatal(err)
	}
	p, err := (*secvec.HTTPProfile)(nil).WithPublishedReads(secvec.HTTPPublishedRead{"/report", "sql", "Books"})
	if err != nil {
		f.Fatal(err)
	}
	w := new(secvec.HTTPRegionWorkspace)
	f.Cleanup(func() { w.Close() })
	for _, q := range []string{
		"sql=select%20%2A%20from%20Books", "sql=SELECT%20*%20FROM%20Books",
		"sql=select+*+from+Books", "sql=SELECT%20%2a%20FROM%20books",
		"sql=select%20%2A%20from%20Books&", "x=select%20%2A%20from%20Books",
		"sql=select%20%2A%20from%20Books%20", "sql=select%20*%20from%20%42ooks",
	} {
		f.Add(q)
	}
	f.Fuzz(func(t *testing.T, q string) {
		if len(q) > 1024 || strings.ContainsAny(q, "\r\n") {
			t.Skip()
		}
		wire := []byte("GET /report?" + q + " HTTP/1.1\r\nHost: public.example\r\n\r\n")
		a, err := filter.ScreenInto(wire, cfg, p, w)
		if err != nil {
			t.Fatal(err)
		}
		b, err := filter.ScreenInto(wire, cfg, nil, w)
		if err != nil {
			t.Fatal(err)
		}
		if a.Alert == b.Alert && a.Review == b.Review && a.Resolution == b.Resolution {
			return
		}
		// An independent one-layer URL decoder must agree with the
		// complete prefix. Neither table nor parameter can be escaped.
		value, ok := strings.CutPrefix(q, "sql=")
		op, tail := strings.CutSuffix(value, "Books")
		prefix, err := url.PathUnescape(op)
		if !ok || !tail || err != nil || len(prefix) != len(vecplan.ReadTablePrefix) || strings.ToLower(prefix) != vecplan.ReadTablePrefix ||
			a.Incomplete || !a.BaseAlert || a.Alert || a.Review || a.Resolution != secvec.HTTPResolvedReportQuery {
			t.Fatalf("catalog changed unrelated request, length %d", len(q))
		}
	})
}
