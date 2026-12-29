//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/httpplan"
)

// An intact protocol column proves only the declared syntax. Effects,
// name bindings, derivatives and message policy are independent gates.
func (c *referenceColumn) literal(v ragel.ViewProfile) bool {
	if c == nil || c.status != 0 || v.Width != c.end-c.start {
		return false
	}
	_, _, ok := publicAlphabet(v.Width, &v.Mask, urlLiteral)
	return ok && projectPublicReference(&c.source, v.Width, c.last, false, false)
}

func (w *HTTPRegionWorkspace) admitReference(out ragel.RegionOutput, d *fieldProjectionDemand) bool {
	i := out.Index()
	m := &w.views.fields[i]
	if m.component != httpValueOnly || m.filename || m.fileContent || m.identifier || m.nameBinding.affectsValue() {
		return false
	}
	c := w.views.headerReference(m)
	if c == nil || c.role != httpplan.HeaderReferer && c.role != httpplan.HeaderOrigin {
		return false
	}
	t, ok := out.Facts().Transforms()
	if !ok || t.Decoded || t.Backslashes != 0 || t.URLBytes != 0 {
		return false
	}
	v, ok := out.Facts().Profile(ragel.TrackRaw)
	if !ok || !c.literal(v) {
		return false
	}
	if c.role == httpplan.HeaderReferer && c.scheme != 0 && w.context.active && w.context.screen {
		w.context.page = true
	}
	d.shape, d.fit = wordLayout(&v)
	return true
}

func wordLayout(v *ragel.ViewProfile) (uint8, float32) {
	if v.Spaces != 0 {
		return DimNaturalTextLike + 1, .8
	}
	if v.Digits == 0 && v.Symbols == 0 {
		return DimAlphaIdentPurity + 1, 1
	}
	return DimAlphaIdentPurity + 1, .22
}

func (w *HTTPRegionWorkspace) commitSparseOutput(out ragel.RegionOutput, shape uint8, fit float32) {
	i := out.Index()
	if w.collectGlobal && w.collectWindows && w.frame.batch.slots[i].loc == LocHeader {
		if win, ok := out.Meta().Window(); ok {
			w.observeNeutralWindow(win)
		}
	}
	w.commitZeroSignalValue(i, out.Width(), shape, fit, &out, nil, nil)
}
