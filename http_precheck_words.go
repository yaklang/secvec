//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
)

func mustHTTPWordReduction(s ragel.WordReductionSpec) *ragel.WordReduction {
	p, err := ragel.CompileWordReduction(s)
	if err != nil {
		panic(err)
	}
	return p
}

type httpPreWords struct{ fielddecision.HTTPWords }

func (s *httpPreWords) observe(w ragel.WordFacts) bool {
	var ok bool
	s.HTTPWords, ok = s.Add(fielddecision.HTTPWord{
		Length: w.End - w.Start, LowerTail: w.Final && w.Tags&fieldplan.WordNonLower == 0,
		Number: w.Tags&fieldplan.WordNonDigit == 0, LeadingZero: w.LeadingZero,
		Reserved: w.SmallDecimal && fielddecision.ReservedOctet(int(w.Decimal)),
		Preview:  w.Preview, Pair: w.Prefix != 0, Action: w.Whole != 0,
		BaseHit: w.Hits&fieldplan.WordBaseHit != 0, PathHit: w.Hits&fieldplan.WordPathHit != 0, Exact: w.Exact != 0,
	})
	return ok
}

// The first prefix is case sensitive. The second uses the same ASCII
// folding and optional separator as the existing identifier lead check.
var identifierLeadForms = fieldplan.CompileWireForms("P[DH]", "(?i:eyj|ro0a|gasv|ac[- :]?ed)")
var identifierPreWords = mustHTTPWordReduction(ragel.WordReductionSpec{Prefix: identifierLeadForms, OmitFieldStats: true})

func acceptIdentifierWord(w ragel.WordFacts) bool {
	return fielddecision.IdentifierWord(w.End-w.Start, w.Hits, w.Prefix&1 != 0, w.Prefix&2 != 0)
}

// Spelling is a lexical fact. Its model weight belongs to SecVec.
func httpWordFit(p fieldplan.HTTPWordPlan, id int) float32 {
	if p.Alphabetic(id) {
		return 1
	}
	return 0.32
}
