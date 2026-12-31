package cookieplan

import "github.com/yaklang/minirehs/ragel"

// Member describes three different coordinate spaces of the same event.
// Equal signs originating in a derived view are never field boundaries.
// ProjectionStart is independent of the physical value start.
type Member struct {
	Start, KeyEnd, Value, End, ProjectionStart int
	Assigned, Identifier, Pair, OrphanHeader   bool
}

// Describe uses only name and layout facts emitted by the list cursor.
func Describe(e *ragel.ListEvent) (m Member) {
	m.Start, m.Value, m.End, m.ProjectionStart = e.Start, e.Start, e.End, e.Start
	if e.Equal <= e.Start {
		m.OrphanHeader = e.BarePrefix && e.End-e.Start >= 8
		return m
	}
	m.KeyEnd, m.Value, m.Assigned, m.Pair = e.Equal, e.Equal+1, true, e.NameMatch
	if m.Pair {
		return m
	}
	m.ProjectionStart = m.Value
	n := m.KeyEnd - m.Start
	if n >= 6 && n <= 255 {
		shape := e.NameShape
		upper, dots, lower, other := int(shape&255), int(shape>>8&255), int(shape>>16&255), int(shape>>24)
		m.Identifier = (dots > 0 || upper >= 3 && lower > 0) && upper+dots+lower+other == n
	}
	return m
}

// RoleFlags reports an independently subscribed whole spelling. A value
// beyond the action limit can still be within the role analysis limit.
func RoleFlags(f ragel.ListFormEvidence) uint32 {
	if !f.Known || f.Overflow {
		return 0
	}
	return uint32(f.Flags) | uint32(FormComplete)
}
