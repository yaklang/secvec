package vecplan

import "github.com/yaklang/minirehs/ragel"

// Evidence preserves independent spellings. A clear bit on a truncated
// spelling is unknown. No caller needs the original bytes to project it.
type Evidence struct {
	Labels            ragel.Class
	Words, Structures uint64
	Status            ragel.GrammarStatus
}

func Project(v ragel.ViewFacts) Evidence {
	return Evidence{Labels: v.Classes, Words: v.Words, Structures: v.Islands, Status: v.Status}
}

func (f Evidence) Has(id ragel.FactID) bool {
	return id > 0 && id <= 64 && f.Structures&(1<<(id-1)) != 0
}

// TextStats is a coverage ledger. Labels are deliberately not combined across
// fields. Counts for the derived spelling include only additional witnesses.
type TextStats struct {
	Numbers, MaxNumberWidth, Expressions, Assignments                       int
	TrueComparisons, FalseComparisons, UnknownComparisons                   int
	Fields, RawBytes, DerivedBytes, SharedBytes, MatcherSteps, IslandStarts int
	Calls, NetworkCalls, DerivedCalls, DerivedNetworkCalls                  int
	Recovered, Incomplete                                                   int
}

func (s *TextStats) Add(f *ragel.FieldFacts) {
	if f.Role == 0 {
		return
	}
	raw, derived := Project(f.Raw), Project(f.Derived)
	// Count one logical spelling per field. Preserve raw as the only basis
	// for aggregates when a requested transformation could not complete.
	expr := f.Raw.Expr
	if f.Derived.View != ragel.RawView && f.Derived.Transform&(ragel.Overflow|ragel.Invalid|ragel.Partial) == 0 {
		expr = f.Derived.Expr
	}
	s.Numbers += expr.Numbers
	s.MaxNumberWidth = max(s.MaxNumberWidth, expr.MaxWidth)
	s.Expressions += expr.Reductions
	s.Assignments += expr.Assignments
	s.TrueComparisons += expr.True
	s.FalseComparisons += expr.False
	s.UnknownComparisons += expr.Unknown
	if raw.Has(Call) {
		s.Calls++
	} else if derived.Has(Call) {
		s.DerivedCalls++
	}
	if raw.Has(NetworkCall) {
		s.NetworkCalls++
	} else if derived.Has(NetworkCall) {
		s.DerivedNetworkCalls++
	}
	if f.Status&ragel.Recovered != 0 {
		s.Recovered++
	}
	if f.Status&(ragel.Partial|ragel.Pending|ragel.Overflow) != 0 {
		s.Incomplete++
	}
}

func (s *TextStats) Charge(v ragel.GrammarStats) {
	s.Fields += v.Fields
	s.RawBytes += v.RawBytes
	s.DerivedBytes += v.DerivedBytes
	s.SharedBytes += v.JoinedBytes
	s.MatcherSteps += v.MatcherSteps
	s.IslandStarts += v.IslandStarts
}
