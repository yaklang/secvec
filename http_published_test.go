//go:build minirehs_regions

package secvec

import (
	"net/url"
	"strings"
	"testing"
)

func FuzzPublishedRead(f *testing.F) {
	filter, err := DefaultHTTPFilter()
	if err != nil {
		f.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		f.Fatal(err)
	}
	p, err := (*HTTPProfile)(nil).WithPublishedReads(HTTPPublishedRead{"/report", "sql", "Books"})
	if err != nil {
		f.Fatal(err)
	}
	w := new(HTTPRegionWorkspace)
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
		if !ok || !tail || err != nil || len(prefix) != len(readTablePrefix) || strings.ToLower(prefix) != readTablePrefix ||
			a.Incomplete || !a.BaseAlert || a.Alert || a.Review || a.Resolution != HTTPResolvedReportQuery {
			t.Fatalf("catalog changed unrelated request, length %d", len(q))
		}
	})
}
