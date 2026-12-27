//go:build minirehs_regions

package fielddecision

import "testing"

func TestHTTPWordDecisionBounds(t *testing.T) {
	for i, tc := range []struct {
		w       HTTPWord
		proceed bool
	}{
		{HTTPWord{Length: 2, Action: true}, true},
		{HTTPWord{Length: 3, Action: true}, false},
		{HTTPWord{Length: 10, Action: true}, false},
		{HTTPWord{Length: 11, Action: true}, true},
		{HTTPWord{Length: 2, BaseHit: true, Exact: true}, false},
		{HTTPWord{Length: 3, BaseHit: true, Exact: true}, true},
		{HTTPWord{Length: 48, BaseHit: true, Exact: true}, true},
		{HTTPWord{Length: 49, BaseHit: true, Exact: true}, false},
		{HTTPWord{Length: 5, BaseHit: true, LowerTail: true}, false},
		{HTTPWord{Length: 40, Preview: true}, false},
	} {
		var d HTTPWords
		d, proceed := d.Add(tc.w)
		if proceed != tc.proceed || tc.w.LowerTail && d.LowerTail != tc.w.Length {
			t.Fatalf("word boundary %d changed", i)
		}
	}
}

func TestHTTPWordDecisionDelays(t *testing.T) {
	for i, c := range []struct {
		w              HTTPWord
		dot, path, sep bool
	}{
		{HTTPWord{Length: 1, Number: true, LeadingZero: true}, false, false, false},
		{HTTPWord{Length: 4, Number: true, LeadingZero: true}, true, false, false},
		{HTTPWord{Length: 4, Number: true, Reserved: true}, false, false, false},
		{HTTPWord{Length: 3, Number: true, Reserved: true}, true, false, false},
		{HTTPWord{Length: 2, Pair: true}, false, false, true},
		{HTTPWord{Length: 3, Pair: true}, false, false, false},
		{HTTPWord{Length: 8, PathHit: true}, false, true, false},
	} {
		var d HTTPWords
		d, first := d.Add(c.w)
		d, next := d.Add(HTTPWord{Length: 5})
		if !first || !next || !d.Accept(false, false, false, false) ||
			d.Accept(true, false, false, false) == c.dot || d.Accept(false, true, false, false) == c.path ||
			d.Accept(false, false, true, false) == c.sep || d.Accept(false, false, false, true) {
			t.Fatalf("deferred condition %d changed", i)
		}
	}
	if !IdentifierWord(7, 0, true, false) || IdentifierWord(8, 0, true, false) ||
		!IdentifierWord(3, 0, false, true) || IdentifierWord(4, 0, false, true) ||
		IdentifierWord(1, 1, false, false) {
		t.Fatal("identifier length or hit boundary changed")
	}
}
