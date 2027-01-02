//go:build minirehs_regions

package fielddecision

// The layout is also used in the declaration of per-track action groups.
// These bits are independent facts. Their priority is a policy decision.
const (
	Shape uint64 = 1 << iota
	Reject
	SlotOrChain
	URL
	Executable
	Header
	Native
	Program
	Launch
	Markup
	Interrupted
	Secondary
	ClassicalEncoded
	ClassicalAuthority
	ClassicalExpression
	ClassicalObject
	ClassicalMarkup
	ProjectionFull
	ProjectionText
)

type Effects struct {
	Raw, Decoded, Base64    uint64
	Known, HasDecoded, Zero bool
}

// Sparse reports the requested morphology witnesses only when all required
// tracks are known. The active HTTP view can differ from the raw spelling.
func (v Effects) Sparse(allowURL bool) (raw, decoded, ok bool) {
	if !v.Known || v.Base64&Secondary != 0 {
		return false, false, false
	}
	if v.Zero {
		return false, false, true
	}
	r, d := v.Raw, v.Decoded
	if !v.HasDecoded {
		d = 0
	}
	combined := r | d
	if combined&(SlotOrChain|Launch|Markup) != 0 || r&(Shape|Reject) == Shape|Reject || d&(Shape|Reject) == Shape|Reject {
		return false, false, false
	}
	if !allowURL && combined&Shape != 0 && combined&URL != 0 {
		return false, false, false
	}
	active := r
	if v.HasDecoded {
		active = d
	}
	if active&Executable != 0 || (combined|v.Base64)&(Header|Native|Program) != 0 {
		return false, false, false
	}
	return r&Shape != 0, d&Shape != 0, true
}

const (
	ExecZero uint16 = 1 << iota
	ExecChecked
	ExecHeader
	ExecNative
	ExecProgram
	ExecRawHTTP
	ExecDecodedHTTP
	ExecRawOperation
	ExecDecodedOperation
)

// Execution keeps the existing ordered vetoes. A raw operation also
// subsumes a decoded operation. A missing observation remains pending.
func (v Effects) Execution(operations bool) uint16 {
	if !v.Known {
		return 0
	}
	r, d := v.Raw, v.Decoded
	if !v.HasDecoded {
		d = 0
	}
	out := ExecChecked
	if r&Executable != 0 {
		out |= ExecRawHTTP
	}
	if d&Executable != 0 {
		out |= ExecDecodedHTTP
	}
	all := r | d | v.Base64
	switch {
	case all&Header != 0:
		return out | ExecHeader
	case all&Native != 0:
		return out | ExecNative
	case all&Program != 0:
		return out | ExecProgram
	}
	if !operations || r&Executable != 0 && (!v.HasDecoded || d&Executable != 0) {
		return out
	}
	if r&(Launch|Interrupted) != 0 {
		return out | ExecRawOperation
	}
	if d&(Launch|Interrupted) != 0 {
		return out | ExecDecodedOperation
	}
	return out
}

// Classical returns only active groups for this spelling. A word without
// structural signals can still carry document or markup observations.
func (v Effects) Classical(decoded, shape bool) uint64 {
	const groups = ClassicalEncoded | ClassicalAuthority | ClassicalExpression | ClassicalObject | ClassicalMarkup
	if !v.Known || decoded && !v.HasDecoded {
		return groups
	}
	if v.Zero {
		return 0
	}
	x := v.Raw
	if decoded {
		x = v.Decoded
	}
	if !shape {
		return x & ClassicalMarkup
	}
	return x & groups
}

// Ranked verifies that both visible tracks can be described entirely
// by morphology, subject to independent positional evidence. It does
// not discharge the role-specific consumers of a completed vector.
func (v Effects) Ranked(decoded bool) (rawShape, decodedShape, ok bool) {
	if !v.Known || decoded != v.HasDecoded || v.Base64&Secondary != 0 {
		return false, false, false
	}
	if v.Zero {
		return false, false, true
	}
	r, d := v.Raw, v.Decoded
	if !decoded {
		d = 0
	}
	const collision = Shape | ProjectionText
	if (r|d)&ProjectionFull != 0 || r&collision == collision || d&collision == collision ||
		(r|d)&Shape != 0 && (r|d)&URL != 0 {
		return false, false, false
	}
	return r&Shape != 0, d&Shape != 0, true
}
