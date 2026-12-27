package fielddecision

type CookieOperandDetail struct {
	Named, Balanced, Inert bool
	LeftWithinLimit        bool
}

// ResolveCookieOperands retains the width and whitespace prerequisites
// of the original raw production. In particular a bare joined spelling
// has no trailing scalar trim unless the prefix consumed it.
func ResolveCookieOperands(f CookieOperands, d CookieOperandDetail) OperandPlan {
	p := PlanCookieOperands(f)
	if p&CheckJoin != 0 {
		if d.Named && d.Balanced && !d.Inert {
			return OperandPresent
		}
		p &^= CheckJoin
	}
	if p&CheckRedirect != 0 {
		if d.LeftWithinLimit {
			return OperandPresent
		}
		p &^= CheckRedirect
	}
	return p
}
