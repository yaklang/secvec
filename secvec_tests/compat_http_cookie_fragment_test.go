package secvec_tests

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans/cookie"
)

func TestCookieFragmentCompoundCues(t *testing.T) {
	// Ordinary punctuation and a complete quotation are not compound
	// operands. The mixed forms below only establish a need for more facts.
	for i, tc := range []struct {
		text        string
		cue, joined bool
	}{
		{"Oak", false, false}, {"Oak  \t", false, false}, {"Oak\tGrove", true, false},
		{"'Meadow'", false, false}, {"Mea'dow'", false, true}, {"\"Meadow\"", false, false},
		{"\"Mea\"dow", false, true}, {"A'bc'\"de\"", false, true}, {"Mead'ow", false, false},
		{"April,May", false, false}, {"{April}", false, false}, {"{April,May}  ", true, false},
		{"${April,May}", true, false}, {"{April,May", false, false}, {"north>east", false, false},
		{"oak>/grove", true, false}, {"a|b", true, false}, {"A&B", true, false},
		{"tea=Oak Grove", false, false}, {"=Oak Grove", false, false}, {"title=Mea'dow'", false, false},
	} {
		cursor := cookieplan.ScreenFields().Read([]byte("; " + tc.text + "; Lake"))
		var ev ragel.ListEvent
		if !cursor.Next(&ev, nil, false) || ev.Has(cookieplan.CompoundCue) != tc.cue || ev.Has(cookieplan.Joined) != tc.joined {
			t.Fatalf("case %d: compound cue mismatch", i)
		}
		if !cursor.Next(&ev, nil, false) || ev.FragmentFacts != 0 {
			t.Fatalf("case %d: cue retained across delimiter", i)
		}
	}
}
