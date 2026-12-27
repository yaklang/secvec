//go:build minirehs_regions

// Package fielddecision consumes committed field facts without access to
// input storage or execution plans.
package fielddecision

// HTTPWord is a value-only projection of one completed lexical run.
type HTTPWord struct {
	Length                                         int
	LowerTail, Number, LeadingZero, Reserved       bool
	Preview, Pair, Action, BaseHit, PathHit, Exact bool
}

// HTTPWords delays only those decisions that depend on later separators.
// A false Add is terminal. The caller must not publish a partial field mask.
type HTTPWords struct {
	LowerTail            int
	ifDot, ifPath, ifSep bool
}

func (s HTTPWords) Add(w HTTPWord) (HTTPWords, bool) {
	n := w.Length
	if w.LowerTail {
		s.LowerTail = n
	}
	if w.Preview || n >= 3 && n <= 10 && w.Action || w.BaseHit && (n < 3 || n > 48 || !w.Exact) {
		return s, false
	}
	s.ifDot = s.ifDot || w.Number && (n > 1 && w.LeadingZero || n <= 3 && w.Reserved)
	s.ifSep = s.ifSep || n == 2 && w.Pair
	s.ifPath = s.ifPath || w.PathHit
	return s, true
}

func (s HTTPWords) Accept(dot, path, separator, blockedPair bool) bool {
	return !blockedPair && !(s.ifDot && dot || s.ifPath && path || s.ifSep && separator)
}

// IdentifierWord accepts only the observed complete word. A prefix bit
// on a shorter token is not evidence of a longer spelling.
func IdentifierWord(n int, hits byte, tagged, encoded bool) bool {
	return hits == 0 && !(n >= 8 && tagged || n >= 4 && encoded)
}
