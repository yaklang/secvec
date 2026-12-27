package fielddecision

type CookieOperandDetail struct {
	Named, Balanced, Inert            bool
	LeftWithinLimit                   bool
	Host, HostLetter, IPv4, Reference bool
	Direct, Simple, Staged, Launch    bool
	Start, End                        uint16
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
	if p&CheckPing != 0 && d.Host && (d.HostLetter || d.IPv4) || p&CheckTransfer != 0 && d.Reference {
		return OperandPresent
	}
	p &^= CheckPing | CheckTransfer
	if p&CheckWrapper != 0 {
		if d.Direct {
			return OperandPresent
		}
		if d.Start == 0 || d.End <= d.Start || int(d.End) > f.Width {
			return p &^ CheckWrapper
		}
		n := d.End - d.Start
		if d.Staged || d.Simple && n <= 128 {
			return OperandPresent
		}
		// A confirmed wrapper interval excludes an independent outer
		// launch. The plain wrapper names are not launch programs. The
		// one shared name requires a terminal ampersand in this form:
		// a separator leaves an empty word, a quote would be unfinished,
		// and the input-tail forms cannot end with that byte. Without
		// an interval the original outer candidate was preserved above.
		if d.Launch && n >= 6 {
			return CheckWrapper
		}
		return 0
	}
	return p
}
