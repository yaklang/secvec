package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

func TestStartRows(t *testing.T) {
	for _, tc := range []struct {
		line, method, path, query, version string
		strict                             bool
	}{
		{"GET /books?page=1 HTTP/1.1", "GET", "/books", "page=1", "HTTP/1.1", true},
		{"POST /file\tname HTTP/1.1", "POST", "/file\tname", "", "", true},
		{"GET\t/p HTTP/1.0", "", "HTTP/1.0", "", "HTTP/1.0", false},
		{"get https://example.test?name=x HTTP/2", "GET", "/", "name=x", "HTTP/2", false},
	} {
		data := []byte(tc.line + "\r\nNext")
		for at := 0; at <= len(tc.line)+1; at++ {
			var cursor ragel.RowReader
			var row ragel.RowFacts
			if err := cursor.Reset(plans.Start().Row(false), 7); err != nil {
				t.Fatal(err)
			}
			if _, ok, err := cursor.Next(data[:at], false, nil, &row); ok || err != nil {
				t.Fatal(at, ok, err)
			}
			n, ok, err := cursor.Next(data[at:], true, nil, &row)
			var e plans.StartLine
			e.Project(&row, false)
			q := ""
			if e.QueryStart >= 0 {
				q = tc.line[e.QueryStart:e.TargetEnd]
			}
			if err != nil || !ok || string(data[n+at:]) != "Next" || e.Next != n+at+7 || tc.line[e.PathStart:e.PathEnd] != tc.path || q != tc.query || e.Method != tc.method || e.RecordVersion != tc.version || e.Supported(true) != tc.strict {
				t.Fatalf("split %d of %q: %+v", at, tc.line, e)
			}
		}
	}
}
