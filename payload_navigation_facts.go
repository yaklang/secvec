package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// AssessNavigation compares committed navigation column facts to the
// owner supplied by the caller. A malformed authority, a target still on
// the same domain, or an unrelated absolute route proves no transfer.
func AssessNavigation(f *ragel.ColumnFormsResult, home *ragel.HostIdentity) IslandAssessment {
	if f == nil || f.Status != 0 || !home.Qualified() {
		return IslandAssessment{}
	}
	a := IslandAssessment{Available: true}
	switch f.Forms {
	case vecplan.RelativeNavigation:
	case vecplan.OwnedNavigation:
		if !home.EqualName(&f.Hosts[0]) {
			return a
		}
	default:
		return a
	}
	target := f.Spans[2]
	if !target.Valid || target.End != f.Width || !f.Hosts[1].Qualified() || home.SameFinalPair(&f.Hosts[1]) {
		return a
	}
	a.Recovered, a.Decoded, a.Contextual = true, true, true
	a.Family = ClassOpenRedirect
	a.RawStart, a.RawEnd = uint32(target.Start), uint32(target.End)
	return a
}
