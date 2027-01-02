package projector

import "github.com/yaklang/secvec/vecplan"

// Selection applies the role exclusions to a complete field. A separately
// committed prototype hit has the same effect as an inline dictionary hit.
func Selection(r vecplan.SelectionFacts, prototype bool) uint8 {
	forms := uint8(r.Forms)
	if prototype || r.Classes&vecplan.SelectionBlocked != 0 {
		forms &^= vecplan.SelectionPlain | vecplan.SelectionLayout
	}
	if r.Classes&vecplan.SelectionPrivate != 0 || r.MinDepth < 0 || r.Depth != 0 || r.MaxDepth > 8 || r.Opens < 1 || r.Opens > 48 {
		forms &^= vecplan.SelectionLocal
	}
	return forms
}
