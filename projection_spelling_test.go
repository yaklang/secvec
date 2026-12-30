package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// A negative source dictionary result has no authority over a different
// spelling. Presence of an escape alone must not create a new subscription.
func TestStructureDemandFollowsSpelling(t *testing.T) {
	terms := witnessTerms{bound: true}
	var flags payloadFlagIDs
	for _, tc := range []struct {
		escaped       bool
		request, want classicalPlan
	}{
		{false, checkStructure, 0},
		{true, checkStructure, checkStructure},
		{true, 0, 0},
	} {
		var mask [4]uint64
		if tc.escaped {
			const esc = '\\'
			mask[esc/64] = 1 << (esc % 64)
		}
		got := terms.refinePlan(tc.request, &mask, false, 0, ragel.ActionFacts{}, ragel.TrackRaw, &flags)
		if got != tc.want {
			t.Fatalf("escaped=%t request=%x got=%x want=%x", tc.escaped, tc.request, got, tc.want)
		}
	}
}
