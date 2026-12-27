//go:build secvec_observe

package probe

import (
	"cmp"
	"slices"
)

// Coverage is summed over independent coordinate spaces. Intensity is the
// ratio of the totals, not the mean of per-field ratios. Without a known
// interval it is null. Logical bytes describe walks, not memory traffic.
//
// At depth d with k distinct operators, one byte contributes 1 to Union,
// d-k to SameOperatorExtra and k-1 to CrossOperatorExtra. Operator here
// means an algorithm, irrespective of its parameters. Exact repetitions
// of selectors remain a separate question answered by Visits.
type Coverage struct {
	Groups, Intervals, LogicalBytes, UnionBytes                         int64
	SameOperatorExtraBytes, CrossOperatorExtraBytes, MultiOperatorBytes int64
	Intensity                                                           *float64
}

type WireCoverage struct {
	Messages, InputBytes      int64
	Protocol, Field, Combined Coverage
	IntersectionBytes         int64
	// A field-local view can be measured without a proven wire mapping.
	DetachedRawBytes int64
}

// Measured counts each independent walk once by operator and shape. Fields
// and Wire are alternate projections; their totals must never be added.
// Excluded records commitments, unknown extents (submitted bytes only),
// unlocated walks and budget losses separately. It never feeds intensity.
type OverlapReport struct {
	Measured, Excluded map[string]*Count
	Fields             Coverage
	ByRoleView         map[string]*Coverage
	Wire               WireCoverage
}

type origin struct {
	role                              string
	field, wireStart, width, detached int
	view                              viewID
	policy                            any
}

func identity(view viewID, policy any) origin {
	return origin{ctx.role, ctx.field, ctx.wireStart, len(ctx.raw), ctx.detached, view, policy}
}

type interval struct{ lo, hi int }
type hit struct {
	interval
	op string
}

type ledger struct {
	OverlapReport
	fields          map[origin][]hit
	protocol, field []hit
	used, sequence  int
}

var walks *ledger

func newLedger() *ledger {
	return &ledger{OverlapReport: OverlapReport{
		Measured: make(map[string]*Count), Excluded: make(map[string]*Count),
		ByRoleView: make(map[string]*Coverage),
	}, fields: make(map[origin][]hit)}
}

func countWalk(table map[string]*Count, key string, n int) {
	if n < 0 {
		panic("probe: negative walk length")
	}
	row := table[key]
	if row == nil {
		row = &Count{}
		table[key] = row
	}
	row.Calls++
	row.Bytes += int64(n)
}

// Committed reports a cursor advance without inferring physical reads.
func Committed(op string, n int) {
	if walks != nil {
		countWalk(walks.Excluded, op+".committed", n)
	}
}

// Unknown records an invoked reader whose actual extent is unavailable.
func Unknown(op string, submitted int) {
	if walks != nil && submitted != 0 {
		countWalk(walks.Excluded, op+".unknown_extent", submitted)
	}
}

// Unidentified distinguishes a known walk length on an unbound source
// (for instance, a string) from an unknown walk length.
func Unidentified(op string, n int) {
	if walks != nil && n != 0 {
		countWalk(walks.Excluded, op+".unidentified", n)
	}
}

func Prefix(op string, b []byte, n int) {
	if walks != nil && n != 0 {
		walks.record(op, ".prefix", b, []interval{{0, n}})
	}
}

func Suffix(op string, b []byte, n int) {
	if walks != nil && n != 0 {
		walks.record(op, ".suffix", b, []interval{{len(b) - n, len(b)}})
	}
}

// Per-request bound for diagnostic storage. Drop whole walks, never clamp a
// range to make it fit, and report the loss even when the origin is known.
const maxIntervals = 1 << 16

func (l *ledger) record(op, shape string, b []byte, spans []interval) {
	n, end := 0, 0
	for _, s := range spans {
		if s.lo < end || s.hi <= s.lo || s.hi > len(b) {
			panic("probe: invalid walk interval")
		}
		n += s.hi - s.lo
		end = s.hi
	}
	if n == 0 {
		return
	}
	view, at, policy := source(b)
	switch {
	case view == unresolved:
		Unidentified(op, n)
		return
	case view == wireView && (ctx.field >= 0 || ctx.phase != "protocol"):
		// A borrowed slice outside the active field has no field identity.
		countWalk(l.Excluded, op+".unscoped", n)
		return
	case len(spans) > maxIntervals-l.used:
		countWalk(l.Excluded, op+".limited", n)
		return
	}
	l.used += len(spans)
	countWalk(l.Measured, op+shape, n)
	project := func(dst []hit, base int) []hit {
		for _, s := range spans {
			dst = append(dst, hit{interval{base + s.lo, base + s.hi}, op})
		}
		return dst
	}
	if view == wireView {
		l.protocol = project(l.protocol, at)
		return
	}
	key := identity(view, policy)
	l.fields[key] = project(l.fields[key], at)
	if view == rawView {
		if ctx.wireStart >= 0 {
			l.field = project(l.field, ctx.wireStart+at)
		} else {
			l.Wire.DetachedRawBytes += int64(n)
		}
	}
}

func (l *ledger) finish(size int) {
	for k, h := range l.fields {
		c := coverage(h)
		l.Fields.add(c)
		label := k.role + viewSuffix[k.view]
		row := l.ByRoleView[label]
		if row == nil {
			row = &Coverage{}
			l.ByRoleView[label] = row
		}
		row.add(c)
	}
	w := &l.Wire
	w.Messages++
	w.InputBytes += int64(size)
	p, f := coverage(l.protocol), coverage(l.field)
	both := coverage(append(l.protocol, l.field...))
	w.Protocol.add(p)
	w.Field.add(f)
	w.Combined.add(both)
	w.IntersectionBytes += p.UnionBytes + f.UnionBytes - both.UnionBytes
	clear(l.fields)
	l.protocol, l.field = nil, nil
	l.used, l.sequence = 0, 0
}

func (c *Coverage) add(d Coverage) {
	c.Groups += d.Groups
	c.Intervals += d.Intervals
	c.LogicalBytes += d.LogicalBytes
	c.UnionBytes += d.UnionBytes
	c.SameOperatorExtraBytes += d.SameOperatorExtraBytes
	c.CrossOperatorExtraBytes += d.CrossOperatorExtraBytes
	c.MultiOperatorBytes += d.MultiOperatorBytes
	if c.UnionBytes != 0 {
		if c.Intensity == nil {
			c.Intensity = new(float64)
		}
		*c.Intensity = float64(c.LogicalBytes) / float64(c.UnionBytes)
	}
}

// Sweep half-open ranges; there is no allocation proportional to input
// length and no per-byte bitmap. Adjacent continuations do not intersect.
func coverage(h []hit) Coverage {
	if len(h) == 0 {
		return Coverage{}
	}
	type event struct {
		x, delta int
		op       string
	}
	points := make([]event, 0, 2*len(h))
	c := Coverage{Groups: 1, Intervals: int64(len(h))}
	for _, r := range h {
		points = append(points, event{r.lo, 1, r.op}, event{r.hi, -1, r.op})
		c.LogicalBytes += int64(r.hi - r.lo)
	}
	slices.SortFunc(points, func(a, b event) int { return cmp.Compare(a.x, b.x) })
	activeOps := make(map[string]int)
	last, depth := 0, 0
	for _, p := range points {
		if depth > 0 {
			width := int64(p.x - last)
			k := len(activeOps)
			c.UnionBytes += width
			c.SameOperatorExtraBytes += width * int64(depth-k)
			c.CrossOperatorExtraBytes += width * int64(k-1)
			if k > 1 {
				c.MultiOperatorBytes += width
			}
		}
		activeOps[p.op] += p.delta
		if activeOps[p.op] == 0 {
			delete(activeOps, p.op)
		}
		depth += p.delta
		last = p.x
	}
	return c
}
