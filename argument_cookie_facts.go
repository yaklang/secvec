//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// A field may satisfy the scalar admission policy without providing a
// uniqueness certificate. Mapped and folded hashes originate in the same
// key transition. Neither fingerprint can prove two keys equal.
type argumentCookieAssignments struct {
	Simple, Distinct bool
}

// cookieAssignmentSet owns the bounded identity summaries for one
// occurrence. No key data cross the view boundary.
type cookieAssignmentSet struct {
	record    assignmentRecord
	mapped    [48]uint32
	n         int
	collision bool
}

func (s *cookieAssignmentSet) observe(pair ragel.FormPair, a ragel.Assignment, width int) {
	s.record.observe(&pair, a, width)
	if s.collision {
		return
	}
	if pair.Equal <= pair.Start || pair.Equal-pair.Start > 48 || s.n >= len(s.mapped) || a.KeyTags&assignmentNonLabel != 0 || a.KeyClass&(assignmentVerb|assignmentLength) != 0 || a.ValueTags&(1<<hppEq) != 0 {
		s.collision = true
		return
	}
	for _, h := range s.mapped[:s.n] {
		if h == a.MappedHash {
			s.collision = true
			return
		}
	}
	s.mapped[s.n] = a.MappedHash
	s.n++
}

func (s *cookieAssignmentSet) facts() argumentCookieAssignments {
	record := &s.record
	return argumentCookieAssignments{
		Simple:   record.n != 0 && !record.invalid && !record.overflow && !record.extraEqual && record.tags&(assignmentSpace|assignmentLine) == 0 && record.plain(uint64(record.tokens)),
		Distinct: s.n != 0 && !s.collision,
	}
}
