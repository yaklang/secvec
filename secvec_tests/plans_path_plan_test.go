package secvec_tests

import (
	"bytes"
	"strings"
	"testing"

	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

// Independent reference for the legacy segment classes. Test exact byte
// semantics, including signed UTF-8 fragments and embedded NUL bytes.
func FuzzPathFacts(f *testing.F) {
	for _, s := range []string{
		"23", "0x10", "cafe", "static.css", "News+and+Events", "C++", "https%3a", "產品", "\x00%@\xFF",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) == 0 || len(b) > 1<<16 {
			return
		}
		var want byte
		if bytes.IndexFunc(b, func(c rune) bool { return c < '0' || c > '9' }) >= 0 {
			want |= plans.PathNonDigit
		}
		if bytes.IndexFunc(b, func(c rune) bool { return !strings.ContainsRune("0123456789abcdefABCDEF", c) }) >= 0 {
			want |= plans.PathNonHex
		}
		if bytes.IndexAny(b, "'\"<>()${};|%") >= 0 {
			want |= plans.PathSpecial
		}
		if bytes.IndexFunc(b, func(c rune) bool { return c >= 128 }) >= 0 {
			want |= plans.PathHigh
		}
		if bytes.IndexByte(b, '%') >= 0 {
			want |= plans.PathPercent
		}
		n := bytes.Count(b, []byte{'+'})
		if n > 0 {
			want |= plans.PathPlus
		}
		v := plans.RequestPath().Segment(b)
		if mask, plus := byte(v.Tags), v.Count; mask != want || plus != n {
			t.Fatalf("mask=%x want=%x plus=%d want=%d", mask, want, plus, n)
		}
		if v.Classes&(vecplan.PathScheme|vecplan.PathEscapedScheme) != 0 && b[len(b)-1] != ':' && want&plans.PathPercent == 0 {
			t.Fatal("skipped an embedded URL scheme")
		}
	})
}
