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
