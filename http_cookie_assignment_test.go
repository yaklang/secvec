//go:build minirehs_regions

package secvec

import (
	"strings"
	"testing"
)

func TestCookieAssignmentFacts(t *testing.T) {
	for _, tc := range []struct {
		data             string
		simple, distinct bool
	}{
		{"a=one&b=two", true, true},
		{"a=one&A=two", false, false},
		{"a.b=one&c=two", false, true},
		{"a=b=c", false, false},
		{"_method=post&n=1", false, false},
		{"key=value&", true, true},
		{"key=value&&a=1", false, false},
		{"name=one&name=two", false, false},
		{"a=one&b=two words", false, true},
		{"a=1&" + strings.Repeat("x", 49) + "=2", true, false},
	} {
		b := []byte(tc.data)
		var lane cookieViewFacts
		m := computeBytePresenceMask(b)
		if got := lane.simple(b, &m); got != tc.simple {
			t.Errorf("%q simple %t", b, got)
		}
		if got := lane.keys(b)&assignmentDistinct != 0; got != tc.distinct {
			t.Errorf("%q distinct %t", b, got)
		}
	}
}

func TestCookieAssignmentProjectionIsolation(t *testing.T) {
	raw := []byte("a=one&a=two")
	decoded := []byte("a=one&b=two")
	var a, b cookieViewFacts
	if a.keys(raw)&assignmentSimple != 0 || b.keys(decoded)&assignmentSimple == 0 {
		t.Fatal("projection leaked")
	}
	var scratch *cookieViewFacts
	if scratch.keys(raw)&assignmentDistinct != 0 || scratch.keys(decoded)&assignmentDistinct == 0 {
		t.Fatal("temporary views aliased")
	}
	if n := testing.AllocsPerRun(100, func() { scratch.keys(raw) }); n != 0 {
		t.Fatal(n)
	}
}
