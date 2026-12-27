package fielddecision

// Stable roles for the lexical witnesses stored in field registers.
const (
	PipelineArgument int32 = iota + 1
	CommandArgument
	ExpressionArgument
	AddressArgument
)

type ArgumentFacts struct {
	Raw, Derived int32
	HasDerived   bool
}

// Keep the original before a derived spelling, and never let a stale
// or unrecognized register select an argument.
func (f ArgumentFacts) Selected() (role int32, derived bool) {
	if f.Raw >= PipelineArgument && f.Raw <= AddressArgument {
		return f.Raw, false
	}
	if f.HasDerived && f.Derived >= PipelineArgument && f.Derived <= AddressArgument {
		return f.Derived, true
	}
	return 0, false
}

// PayloadContext is unavailable to a lexical recognizer. All exclusions
// precede interpretation of the selected role.
type PayloadContext struct {
	Alerted, Vetoed, Quoted, HasFence          bool
	WireWidth, ViewWidth, Scanned, Nulls, High int
}

func (c PayloadContext) AllowsArgument() bool {
	return !c.Alerted && !c.Vetoed && !c.Quoted && !c.HasFence && c.WireWidth == c.ViewWidth && c.WireWidth == c.Scanned && c.Nulls == 0 && c.High == 0
}
