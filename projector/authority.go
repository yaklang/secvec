package projector

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// AuthorityConflict compares two values of an already identified key.
// The caller owns field identity and ordering. The two values must come
// from the same AuthorityValues declaration.
func AuthorityConflict(key, a, b ragel.AtomFacts) bool {
	if a.Width == 0 || b.Width == 0 || a.Excluded || b.Excluded {
		return false
	}
	opposed := func(x, y ragel.Class) bool {
		return a.Class&x != 0 && b.Class&y != 0 || b.Class&x != 0 && a.Class&y != 0
	}
	switch key.Class {
	case vecplan.AuthorityMethod:
		return a.Class&b.Class&vecplan.AuthorityVerb != 0 && a.ID != b.ID
	case vecplan.AuthorityRole, vecplan.AuthorityLevel:
		if opposed(vecplan.AuthorityHighRole, vecplan.AuthorityLowRole) {
			return true
		}
		return key.Class == vecplan.AuthorityLevel && a.Unsigned && b.Unsigned &&
			a.Width <= 6 && b.Width <= 6 && min(a.Number, b.Number) <= 1 && max(a.Number, b.Number) >= 5
	case vecplan.AuthorityFlag:
		return opposed(vecplan.AuthorityTrue, vecplan.AuthorityFalse)
	case vecplan.AuthorityAccess:
		return opposed(vecplan.AuthorityHighAccess, vecplan.AuthorityLowAccess)
	case vecplan.AuthorityAction:
		return opposed(vecplan.AuthorityDestructive, vecplan.AuthorityReadOnly)
	case vecplan.AuthorityStatus:
		return opposed(vecplan.AuthorityApproved, vecplan.AuthorityPending) ||
			opposed(vecplan.AuthorityActive, vecplan.AuthorityTerminated)
	case vecplan.AuthorityCommand:
		return (a.Class|b.Class)&vecplan.AuthorityShell != 0 && a.ID != b.ID
	case vecplan.AuthorityAmount, vecplan.AuthorityPrice:
		if !a.Numeric || !b.Numeric {
			return false
		}
		if a.Number > b.Number {
			a, b = b, a
		}
		switch {
		case a.Number < 0:
			return a.Number != b.Number
		case b.Number >= 1 && a.Number < 1 && (a.Number == 0 || a.Point):
			return true
		default:
			return key.Class == vecplan.AuthorityAmount && a.Number > 0 && b.Number >= 50*a.Number
		}
	}
	return false
}

// PartAuthority retains only committed offsets of the first disagreement.
// RawEnd is exclusive. All spans belong to the containing record's origin.
type PartAuthority struct {
	Key, First, Later ragel.GrammarSpan
	Conflict          bool
}

func (r *PartAuthority) Observe(e ragel.LineBinding) {
	if r.Conflict || !e.Repeated || !AuthorityConflict(e.Key, e.First, e.Value) {
		return
	}
	*r = PartAuthority{Key: e.KeySpan, First: e.FirstSpan, Later: e.ValueSpan, Conflict: true}
}
