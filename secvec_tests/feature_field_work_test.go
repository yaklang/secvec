//go:build minirehs_regions && minirehs_observe

package secvec_tests

import (
	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
	"testing"
)

func TestFieldWorkNoDeferredRead(t *testing.T) {
	d, err := sv.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := sv.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w sv.HTTPRegionWorkspace
	defer w.Close()
	var report sv.HTTPWork
	if !w.ObserveWork(&report) {
		t.Fatal("observation unavailable")
	}
	start := ragel.RegionEvalEntries()
	for _, dense := range []bool{false, true} {
		cfg.DisableSparseActive = dense
		for _, request := range []string{
			"GET /?x=green%20tea&x=blue HTTP/1.1\r\nHost: example.invalid\r\nCookie: a=2; b=%7B%22a%22%3A1%7D; a=%2\r\n\r\n",
			"POST / HTTP/1.1\r\nHost: example.invalid\r\nContent-Type: application/json\r\n\r\n{\"group\":[{\"name\":\"one\"},{\"name\":\"two\"}]}",
			"GET /?x=%25&x=%2 HTTP/1.1\r\nHost: example.invalid\r\nCookie: k=1; empty=; k=2\r\n\r\n",
		} {
			report.Reset()
			if _, e := d.DetectInto([]byte(request), cfg, nil, &w); e != nil {
				t.Fatal(e)
			}
			if report.Reads.Messages != 1 || report.Reads.Known.Calls == 0 || report.Reads.SameOperation != 0 || report.Reads.DifferentOperations != 0 || report.Reads.Dropped.Calls != 0 || report.Counters["repeat-commit"].Calls != 0 || report.Counters["incomplete-ranked"].Calls != 0 {
				t.Fatalf("unexpected visits %+v counters=%v", report.Reads, report.Counters)
			}
			for _, role := range []ragel.Role{plans.CookieValue, plans.QueryValue, plans.JSONString} {
				q := report.Roles[role]
				if q.Matcher > q.Source+q.Derived-q.Shared || q.Shared > q.Derived || q.Ranked+q.Sparse+q.Identifiers != q.Committed || q.Committed > q.Fields {
					t.Fatalf("role=%d counts=%+v", role, q)
				}
			}
		}
	}
	if ragel.RegionEvalEntries() != start {
		t.Fatal("existing field reopened in diagnostic builds")
	}
}

func TestFieldWorkRejectHiddenRepeat(t *testing.T) {
	var book ragel.WorkLedger
	source := ragel.WorkView{WorkOrigin: ragel.WorkOrigin{Field: 7, Start: 100, End: 120, Role: 9, Mapped: true}}
	read := func(v ragel.WorkView, op uint16, start, end int) {
		book.Visit(v, ragel.WorkOperation{Kind: op}, start, end)
	}
	book.Begin()
	read(source, 1, 0, 11)
	read(source, 1, 11, 20)
	derived := source
	derived.Transform = 2
	read(derived, 1, 0, 20)
	book.Close()
	if !book.Total.Verified() || book.Total.SameOperation != 0 || book.Total.DifferentOperations != 0 || book.Total.ViewUnion != 40 {
		t.Fatalf("distinct view or continuation billed twice: %+v", book.Total)
	}
	book.Reset()
	book.Begin()
	via := func(fn func()) { fn() }
	match := func() { read(source, 2, 0, 20) }
	via(match)
	via(match)
	read(source, 3, 7, 13)
	book.Close()
	if book.Total.Verified() || book.Total.SameOperation != 20 || book.Total.DifferentOperations != 6 {
		t.Fatalf("repeat invisible: %+v", book.Total)
	}
}
