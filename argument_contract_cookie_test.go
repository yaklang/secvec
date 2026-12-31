//go:build minirehs_regions

package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// The pair subscription belongs to the declared HTTP program. Only copy
// the detached shape; expired RegionFacts must not survive a field commit.
func argumentContractPairs(t *testing.T) func([]byte) ragel.PairShapeFacts {
	t.Helper()
	// The standalone payload declaration does not subscribe to HTTP
	// pair shapes. Bind the production declaration to its actual role.
	b := ragel.NewBuilder()
	if err := b.ObservePairShape(cookiePairs, 1<<roleCookieVal); err != nil {
		t.Fatal(err)
	}
	program, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { program.Close() })
	scanner, err := program.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { scanner.Close() })
	var result ragel.PairShapeFacts
	var delivered int
	receive := func(out ragel.RegionOutput) {
		delivered++
		var ok bool
		result, ok = cookiePairs.Capture(out.Facts(), ragel.TrackRaw)
		if !ok || out.Meta().FieldRole != roleCookieVal {
			t.Fatal("missing cookie pair subscription", ok, out.Meta().FieldRole)
		}
	}
	return func(data []byte) ragel.PairShapeFacts {
		delivered = 0
		if err := scanner.BeginOptionsOutputs(0, ragel.StreamOptions{EnableInlineDecode: true}, ragel.RegionLimits{}, receive); err != nil {
			t.Fatal(err)
		}
		scanner.SetNextFieldRole(roleCookieVal)
		if ok, err := scanner.Push(0, data); !ok || err != nil {
			t.Fatal(ok, err)
		}
		if _, err := scanner.Finish(); err != nil || delivered != 1 {
			t.Fatal(err, delivered)
		}
		return result
	}
}

func captureCookieAssignments(input []byte) argumentCookieAssignments {
	var set cookieAssignmentSet
	cur := cookieAssignmentPlan.Read(input)
	var pair ragel.FormPair
	for cur.Next(&pair, nil) {
		set.observe(pair, cur.Assignment(), len(input))
	}
	return set.facts()
}
