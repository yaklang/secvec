package secvec

import (
	"bytes"
	"testing"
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
		if !isAllDigits(string(b)) {
			want |= pathNonDigit
		}
		if !isAllHexBytes(b) {
			want |= pathNonHex
		}
		if bytes.IndexAny(b, "'\"<>()${};|%") >= 0 {
			want |= pathSpecial
		}
		if hasHighByteSlice(b) {
			want |= pathHigh
		}
		if bytes.IndexByte(b, '%') >= 0 {
			want |= pathPercent
		}
		n := bytes.Count(b, []byte{'+'})
		if n > 0 {
			want |= pathPlus
		}
		v := pathFields.Segment(b)
		if mask, plus := byte(v.Tags), v.Count; mask != want || plus != n {
			t.Fatalf("mask=%x want=%x plus=%d want=%d", mask, want, plus, n)
		}
		if v.Classes&(pathScheme|pathEscapedScheme) != 0 && b[len(b)-1] != ':' && want&pathPercent == 0 {
			t.Fatal("skipped an embedded URL scheme")
		}
	})
}

func TestPathRegionTemplateIsolation(t *testing.T) {
	for _, s := range []string{"/catalog/en+gb+uk/report", "/ABC+/C++/C++Book/1000", "/aa/使用+手册+语言/42/0ff1100ccaffee00", "/fs/https%3a//example.invalid/red+blue+green", "/v2/.well-known/./book+list+more"} {
		p := []byte(s)
		var legacy, screen httpParamBatch
		screen.regions = &httpRegionBudget{screen: true}
		a, d, n := normalizePathInto(p, p, s, nil, &legacy)
		b, e, m := normalizePathInto(p, p, s, nil, &screen)
		if !bytes.Equal(a, b) || d != e || n != m {
			t.Fatalf("template changed: %q %q", a, b)
		}
	}
}
