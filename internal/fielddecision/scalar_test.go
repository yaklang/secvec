package fielddecision

import "testing"

func TestScalarSpellingEvidence(t *testing.T) {
	for i, x := range []struct {
		f    ScalarFacts
		want ScalarKind
		ok   bool
	}{
		{ScalarFacts{Width: 0, Integer: true}, 0, false},
		{ScalarFacts{Width: 24, Integer: true}, ScalarNumber, true},
		{ScalarFacts{Width: 25, Integer: true}, 0, false},
		{ScalarFacts{Width: 32, Integer: true, Hex: true}, ScalarHex, true},
		{ScalarFacts{Width: 32, LettersAF: true, Hex: true}, 0, false},
		{ScalarFacts{Width: 36, Hex: true}, 0, false},
		{ScalarFacts{Width: 36, UUID: true}, ScalarHex, true},
		{ScalarFacts{Width: 23, WholeWord: true, HasLetter: true}, ScalarIdentifier, true},
		{ScalarFacts{Width: 23, WholeWord: true, HasLetter: true, Rejected: true}, 0, false},
		{ScalarFacts{Width: 8, WholeWord: true, HasLetter: true, Carrier: true}, 0, false},
		{ScalarFacts{Width: 7, WholeWord: true, HasLetter: true, Carrier: true}, ScalarIdentifier, true},
		{ScalarFacts{Width: 7, WholeWord: true, HasLetter: true, LeadingDash: true}, 0, false},
	} {
		if got, ok := Scalar(x.f); ok != x.ok || got != x.want {
			t.Fatal(i, got, ok)
		}
	}
}
