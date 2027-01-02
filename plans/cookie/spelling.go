package cookieplan

// Spelling is a single list-value observation. The mask preserves exact
// case. Keep decoded values in independent observations. A zero value
// is uncommitted and differs from a measured empty value.
type Spelling struct {
	Width    int
	Mask     [4]uint64
	Forms    uint64
	Measured bool
}

// ReadSpelling classifies a standalone value once. During framing use
// the event's existing form and alphabet measurements instead.
func ReadSpelling(value []byte) Spelling {
	forms, mask := ScreenFields().ProjectSpelling(value)
	return Spelling{Width: len(value), Mask: mask, Forms: forms, Measured: true}
}
