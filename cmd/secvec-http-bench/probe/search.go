//go:build secvec_observe

package probe

import "slices"

// Search measures one discontinuous walk. Multiple probes of an endpoint
// within the walk contribute once. The result offset is not a read frontier.
// Never keep the input or the search pattern in the interval ledger.
type Search struct {
	spans   []interval
	limited bool
}

const maxSearchRanges = 64

// Index preserves the original short-circuit expression. Only subscripts
// the reader actually evaluates reach the probe.
func (s *Search) Index(base, i int) int {
	s.Range(base+i, base+i+1)
	return i
}

// Range receives only ranges actually inspected, including the short-circuit
// sides of comparisons. Keep the union sorted even for backwards probes.
func (s *Search) Range(lo, hi int) {
	if walks == nil || s.limited || lo == hi {
		return
	}
	if lo < 0 || hi < lo {
		panic("probe: invalid search range")
	}
	i := len(s.spans)
	for i > 0 && s.spans[i-1].hi >= lo {
		i--
	}
	j := i
	for j < len(s.spans) && s.spans[j].lo <= hi {
		lo = min(lo, s.spans[j].lo)
		hi = max(hi, s.spans[j].hi)
		j++
	}
	if i == j && len(s.spans) == maxSearchRanges {
		s.limited = true
		return
	}
	s.spans = slices.Replace(s.spans, i, j, interval{lo, hi})
}

func (s *Search) Finish(op string, b []byte, selector any) {
	if walks == nil {
		return
	}
	if s.limited {
		countWalk(walks.Excluded, op+".sparse_limited", len(b))
		visit(op, "", b, selector, 0)
		return
	}
	n := 0
	for _, r := range s.spans {
		n += r.hi - r.lo
	}
	walks.record(op, ".sparse", b, s.spans)
	visit(op, "", b, selector, n)
}
