//go:build minirehs_regions

package secvec

import (
	"errors"
)

type httpContentSlots struct {
	mode          ContentMode
	values, names []ContentViews
	beforeRefocus ContentViews
}

// SetContentMode requests observations for retained HTTP regions on
// subsequent calls. Set this once per worker. ContentOff releases the
// buffers. A value slot and an identifier slot pool each grow at most to
// their K high-water mark. The optional user-agent cache is bypassed while
// observations are requested so both paths see complete counters.
func (w *HTTPRegionWorkspace) SetContentMode(mode ContentMode) error {
	if w == nil || mode > ContentDetailed {
		return errors.New("secvec: invalid HTTP content mode or workspace")
	}
	w.content = httpContentSlots{mode: mode}
	return nil
}

// RegionContent returns a detached profile for the zero-based position
// in the most recent successful Regions.Fields slice, not the input
// ordinal. Call before reusing the workspace. A fast scalar has no dense
// content vector. Its shape and the original region remain available.
func (w *HTTPRegionWorkspace) RegionContent(position int) (ContentProfile, bool) {
	p, ok := w.regionContent(position)
	if !ok {
		return ContentProfile{}, false
	}
	return p.Raw, true
}

// RegionContentViews uses the same ranked position as RegionContent.
// Both vectors come from the original lane before optional legacy refocus.
// No bytes are retained. The bool says the slot was observed, even if
// normalization did not produce a second view.
func (w *HTTPRegionWorkspace) RegionContentViews(position int) (ContentViews, bool) {
	p, ok := w.regionContent(position)
	if !ok {
		return ContentViews{}, false
	}
	return *p, true
}

func (w *HTTPRegionWorkspace) regionContent(position int) (*ContentViews, bool) {
	if w == nil || w.content.mode == ContentOff || uint(position) >= uint(len(w.out)) {
		return nil, false
	}
	ranks := w.top.Finish()
	slots := w.content.values
	if w.out[position].Identifier {
		position -= len(ranks)
		ranks = w.identifiers.top.Finish()
		slots = w.content.names
	}
	if uint(position) >= uint(len(ranks)) || uint(ranks[position].Slot) >= uint(len(slots)) {
		return nil, false
	}
	return &slots[ranks[position].Slot], true
}
