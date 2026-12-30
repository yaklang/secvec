//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
)

// The scanner alone establishes identity. These entries retain neither
// raw keys nor scratch lanes. A private syntax plan has no shared source.
// Each assignment keeps its own role, decoded offsets, context and rank.
type sharedProjection struct {
	source            ragel.RegionSource
	prefix            PVec2x
	width             int
	normalized, merge bool
	businessVeto      uint8
}

type projectionTable struct {
	slots    [ragel.MaxArenaRegions]sharedProjection
	reused   int
	slotMask uint64
	active   bool
}

func (p *projectionTable) end() {
	clear(p.slots[:])
	p.active = false
}

// HTTPValueSharing describes one candidate for sharing an already
// committed value. Identity remains the responsibility of the field plan.
type HTTPValueSharing struct {
	Width, Limit                                       int
	Semantic, Quoted, Argument, Filename, EligibleRole bool
}

// Accepts checks the profile without revisiting the source spelling.
func (f HTTPValueSharing) Accepts(v ragel.ViewProfile) bool {
	return v.Width >= 8 && v.Width <= 64 && v.Width <= f.Limit && f.Width == v.Width && !maskHas(&v.Mask, '+') &&
		f.Semantic && !f.Quoted && !f.Argument && !f.Filename && f.EligibleRole
}
