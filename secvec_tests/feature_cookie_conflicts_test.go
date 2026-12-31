//go:build minirehs_regions

package secvec_tests

import (
	sv "github.com/yaklang/secvec"
	"testing"
)

func TestCookieFieldConflictsStayInOneMessage(t *testing.T) {
	f, err := sv.DefaultHTTPFilter()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := sv.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w sv.HTTPRegionWorkspace
	const prefix = "GET / HTTP/1.1\r\nHost: example.test\r\nCookie: "
	const next = "\r\nCookie: "
	for i, tst := range []struct {
		v        string
		conflict bool
	}{
		{"mode=full" + next + "mode=wide", true},
		{"mode=wide" + next + "mode=wide", false},
		{"mode=full; mode=wide", false},
		{"mode=full; mode=wide" + next + "mode=full", false},
		{"mode=full; mode=wide" + next + "mode=wide", true},
		{"mode=full" + next + "mode=full; mode=wide", false},
		{"mode=full" + next + "mode=full; mode=wide" + next + "mode=wide", true},
		{"mode=full" + next + "Mode=wide", false},
		{"mode=full" + next + "new=x; mode=Full", true},
		{"a=1; mode=wide" + next + "a=1; mode=wide", false},
		{"a=1; mode=wide" + next + "a=1; mode=wide" + next + "a=2", true},
		{"mode=wide" + next + "other=wide", false},
		{"mode=one%3Bmode%3Dtwo" + next + "other=two", false},
		{"mode=one%3Bmode%3Dtwo" + next + "mode=one%3Bmode%3Dxx", true},
		{"n=x; mode" + next + "mode=full", false},
		{"a=1", false},
	} {
		got, _, _, e := f.ReviewFactsInto([]byte(prefix+tst.v+"\r\n\r\n"), cfg, nil, &w)
		if e != nil || (got.Evidence.Kind == sv.HTTPBehaviorTrustHeaderPoison) != tst.conflict {
			t.Errorf("case %d: conflict=%v, got kind=%d err=%v", i, tst.conflict, got.Evidence.Kind, e)
		}
	}
}
