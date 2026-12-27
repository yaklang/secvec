package fielddecision

// CookieFragment is a committed raw span, never a decoded argument.
// A negative assignment offset distinguishes an orphan from an empty key.
type CookieFragment struct {
	Start, End, Equal                            int
	First                                        bool
	Terminal, Simple, Delay, Joined, CompoundCue bool
}

// FragmentResult leaves a compound production explicit until all its
// operands and quoting rules can be committed as independent facts.
type FragmentResult uint8

const (
	FragmentAbsent FragmentResult = iota
	FragmentPresent
	FragmentNeedsCompound
)

func DecideCookieFragment(f CookieFragment) FragmentResult {
	n := f.End - f.Start
	if f.First || f.Equal >= 0 || n < 3 || n > 512 {
		return FragmentAbsent
	}
	if f.Delay && n >= 7 && n <= 12 || f.Terminal && f.Simple && n <= 128 {
		return FragmentPresent
	}
	if f.CompoundCue || f.Joined && n >= 4 && n <= 64 {
		return FragmentNeedsCompound
	}
	return FragmentAbsent
}

// CookieOperands contains only committed facts for a later unassigned
// fragment. Each bit in the result names an independent unfinished
// production. A prefix on its own never establishes a terminal role.
type CookieOperands struct {
	Width                                                     int
	Staged, Redirect, Launch, Joined, Wrapper, Ping, Transfer bool
}

type OperandPlan uint8

const (
	OperandPresent OperandPlan = 1 << iota
	CheckLaunch
	CheckJoin
	CheckRedirect
	CheckWrapper
	CheckPing
	CheckTransfer
)

func PlanCookieOperands(f CookieOperands) OperandPlan {
	if f.Width < 3 || f.Width > 512 {
		return 0
	}
	// The whole span bounds the trimmed left operand. For a longer
	// redirect only the actual operand length settles the 128-byte rule.
	if f.Staged || f.Redirect && f.Width <= 128 {
		return OperandPresent
	}
	var p OperandPlan
	if f.Launch && f.Width >= 6 {
		p |= CheckLaunch
	}
	if f.Joined && f.Width >= 4 && f.Width <= 64 {
		p |= CheckJoin
	}
	if f.Redirect {
		p |= CheckRedirect
	}
	if f.Wrapper {
		p |= CheckWrapper
	}
	if f.Ping {
		p |= CheckPing
	}
	if f.Transfer {
		p |= CheckTransfer
	}
	return p
}
