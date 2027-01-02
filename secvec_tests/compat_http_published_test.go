//go:build minirehs_regions

package secvec_tests

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/vecplan"
)

func TestPublishedReadConfiguration(t *testing.T) {
	for _, bad := range []secvec.HTTPPublishedRead{
		{Path: "", Parameter: "sql", Table: "Items"}, {Path: "not-a-path", Parameter: "sql", Table: "Items"}, {Path: "/shop//public", Parameter: "sql", Table: "Items"}, {Path: "/./", Parameter: "sql", Table: "Items"}, {Path: "/../shop", Parameter: "sql", Table: "Items"}, {Path: "/shop?draft", Parameter: "sql", Table: "Items"},
		{Path: "/shop", Parameter: "price=", Table: "Items"}, {Path: "/shop", Parameter: "", Table: "Items"}, {Path: "/shop", Parameter: "sql", Table: ""}, {Path: "/shop", Parameter: "sql", Table: "1"}, {Path: "/*", Parameter: "sql", Table: "*"},
		{Path: "/shop", Parameter: "sql", Table: "x WHERE 1"}, {Path: "/shop", Parameter: "sql", Table: "PG_Class"}, {Path: "/shop", Parameter: "sql", Table: "sqlite_master"}, {Path: "/shop", Parameter: "sql", Table: "user.log"}, {Path: "/shop", Parameter: "sql", Table: strings.Repeat("x", 64)},
	} {
		if p, err := (*secvec.HTTPProfile)(nil).WithPublishedReads(bad); p != nil || err == nil {
			t.Fatalf("accepted %+v", bad)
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
	p, err := (*secvec.HTTPProfile)(nil).WithPublishedReads(secvec.HTTPPublishedRead{Path: "/report", Parameter: "sql", Table: "Books"})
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
