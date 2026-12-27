package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
)

// Project a harmless substitute dictionary through the same grammar.
// The oracle keeps only the counts and quote state of the original loop.
func TestCookieJoinedOrdinary(t *testing.T) {
	forms := cookieJoinForms("tea|te")
	detail := ragel.CookieFragmentPlan{Forms: compileWireForms(forms...), First: cookieJoinName}
	p, err := ragel.CompileCookieNamesWithFragmentDetail(cookieFieldSchema(true), bindingKeys,
		ragel.CookieFragmentPlan{Forms: cookieFragmentForms, First: cookieSimple, Prefixes: cookiePrefixes, ContinueAfter: " \t\r\n\v\f'\"|>,"}, detail, cookieDetailGuard)
	if err != nil {
		t.Fatal(err)
	}
	oracle := func(s string) bool {
		if len(s) < 4 || len(s) > 64 {
			return false
		}
		trim := func(v string) string { return strings.Trim(v, " \t\r\n\v\f") }
		if s[0] == '|' {
			s = trim(s[1:])
		}
		if strings.HasPrefix(s, "eval ") || strings.HasPrefix(s, "eval\t") {
			s = trim(s[5:])
		}
		var q byte
		var joined bool
		start, n := 0, 0
		for i := 0; i < len(s); i++ {
			c := s[i]
			if c != '\'' && c != '"' {
				if n == 3 || c != "tea"[n] {
					return false
				}
				n++
				continue
			}
			if q == 0 {
				q = c
				start = n
				continue
			}
			if c != q {
				return false
			}
			joined = joined || n > 0 && (i+1 < len(s) || start > 0 && n > start)
			q = 0
		}
		return q == 0 && joined && n >= 2
	}
	n := 0
	verify := func(s string) {
		c := p.Read([]byte("; " + s))
		var e ragel.CookieEvent
		if !c.Next(&e, nil, false) {
			t.Fatal("missing fragment")
		}
		f := fielddecision.CookieOperands{Width: e.End - e.Start, Joined: e.Has(cookieJoined) || e.Has(cookiePrefixedJoin)}
		d := fielddecision.CookieOperandDetail{Named: e.Has(cookieJoinName), Balanced: e.Has(cookieJoinBalanced), Inert: e.Has(cookieJoinInert)}
		v := fielddecision.ResolveCookieOperands(f, d)
		n++
		if v&fielddecision.CheckJoin != 0 || (v == fielddecision.OperandPresent) != oracle(s) {
			t.Fatalf("join %d: wrong result", n)
		}
	}
	parts := []string{"", "'", "\"", "''", `""`, `'"`, `"'`, "'''"}
	for _, begin := range []string{"", "|\v", "eval\t", "| eval \f"} {
		for _, a := range parts {
			for _, b := range parts {
				for _, c := range parts {
					for _, end := range []string{"", "a", "a'", "a\"", "a''", "a'\v", "e", "\f"} {
						verify(begin + a + "t" + b + "e" + c + end)
					}
				}
			}
		}
	}
	for _, n := range []int{58, 59, 60, 61} {
		verify("|" + strings.Repeat(" ", n) + "t'e'")
	}
}
