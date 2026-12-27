package fielddecision

// ResolveCookieEquality consumes an independent raw spelling comparison
// only for the complete production that requested it. Incomplete evidence
// and conflicting facts cannot change the pending decision.
func ResolveCookieEquality(p OperandPlan, unknown, equal, different bool) OperandPlan {
	if p != CheckLaunch || unknown || equal == different {
		return p
	}
	if equal {
		return OperandPresent
	}
	return 0
}
