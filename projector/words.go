//go:build minirehs_regions

package projector

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// WordReducer combines word events until the delimiter mask is committed.
// Start a zero reducer for each independent field spelling.
type WordReducer struct{ fielddecision.HTTPWords }

func (s *WordReducer) Observe(w ragel.WordFacts) bool {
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

// WordSummary never borrows the field or the reduction workspace.
type WordSummary struct {
	Mask               [4]uint64
	Symbols, LowerTail int
	Pairs              byte
	Ready, Accepted    bool
}

// Finish commits field-wide decisions. Rejection preserves the observed
// tail, but cannot publish masks accumulated over an incomplete prefix.
func (s WordReducer) Finish(mask [4]uint64, count int, pairs byte, status ragel.GrammarStatus) (v WordSummary) {
	v.Ready, v.LowerTail = true, s.LowerTail
	if status != 0 {
		return
	}
	has := func(c byte) bool { return mask[c>>6]&(uint64(1)<<(c&63)) != 0 }
	dot := has('.')
	path := dot || has('/') || has(':')
	sep := path || has(' ') || has('|') || has(',')
	v.Accepted = s.Accept(dot, path, sep, pairs&fieldplan.PairAlways != 0)
	v.Mask, v.Symbols, v.Pairs = mask, count, pairs
	return
}

// AcceptIdentifier evaluates only the already-observed word.
func AcceptIdentifier(w ragel.WordFacts) bool {
	return fielddecision.IdentifierWord(w.End-w.Start, w.Hits, w.Prefix&1 != 0, w.Prefix&2 != 0)
}
