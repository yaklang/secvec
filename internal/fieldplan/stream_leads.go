//go:build minirehs_regions

package fieldplan

import "github.com/yaklang/minirehs/ragel"

const (
	LeadSerial uint64 = 1 << iota
	LeadTransfer
	LeadEnvelope
	LeadObjectStream
)

// Leads shares the start-of-track automaton with the expression plan.
// The length requirements of different consumers do not change the
// literal or its origin. Leave them to the projection.
var leads = func() *ragel.AnchorPlan {
	var terms []ragel.Anchor
	add := func(bit uint8, fold bool, alternatives ...string) {
		for _, term := range alternatives {
			terms = append(terms, ragel.Anchor{Text: term, Bit: bit, Mode: ragel.PrefixSOI, FoldASCII: fold})
		}
	}
	add(0, true, "eyj", "ro0a", "gasv", "aced", "ac ed", "ac-ed", "ac:ed")
	add(1, false, "PD", "PH", "PC", "PG", "PK", "BAh", "UEs", "TVq", "Tzo", "f0V", "YTo", "Czo", "_wE")
	add(2, false, "eyJ")
	add(3, true, "aced")
	p, err := ragel.CompileAnchors(ragel.TrackMaskRaw|ragel.TrackMaskDecoded, terms...)
	if err != nil {
		panic(err)
	}
	return p
}()

func Leads() *ragel.AnchorPlan { return leads }
