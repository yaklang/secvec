//go:build minirehs_regions

package secvec

import (
	"regexp"
	"strings"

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

// Reuse the existing two-character declaration. Only the ASCII
// representative of each case pair needs a spelling in the classifier.
func compileHTTPPreWords(exact *ragel.ExactWords) *ragel.WordReduction {
	const chars = "abcdefghijklmnopqrstuvwxyz0123456789_-"
	var pairs []string
	for i := range chars {
		for j := range chars {
			if isStage0Blocked2CharWord(chars[i], chars[j]) {
				pairs = append(pairs, regexp.QuoteMeta(string([]byte{chars[i], chars[j]})))
			}
		}
	}
	return mustHTTPWordReduction(ragel.WordReductionSpec{
		Exact: exact, Whole: shortActionForms,
		Prefix:  fieldplan.CompileWireForms("(?i:" + strings.Join(pairs, "|") + ")"),
		Decimal: true, URLPreview: true,
	})
}

type httpPreWords struct{ fielddecision.HTTPWords }

func (s *httpPreWords) observe(w ragel.WordFacts) bool {
	var ok bool
	s.HTTPWords, ok = s.Add(fielddecision.HTTPWord{
		Length: w.End - w.Start, LowerTail: w.Final && w.Tags&wordNonLower == 0,
		Number: w.Tags&wordNonDigit == 0, LeadingZero: w.LeadingZero,
		Reserved: w.SmallDecimal && isReservedIPFirstOctet(int(w.Decimal)),
		Preview:  w.Preview, Pair: w.Prefix != 0, Action: w.Whole != 0,
		BaseHit: w.Hits&wordBaseHit != 0, PathHit: w.Hits&wordPathHit != 0, Exact: w.Exact != 0,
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
