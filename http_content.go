//go:build minirehs_regions

package secvec

import (
	"errors"

	"github.com/yaklang/minirehs/ragel"
)

type httpContentSlots struct {
	mode          ContentMode
	values, names []ContentProfile
	beforeRefocus ContentProfile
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
	if w == nil || w.content.mode == ContentOff || uint(position) >= uint(len(w.out)) {
		return ContentProfile{}, false
	}
	ranks := w.top.Finish()
	slots := w.content.values
	if w.out[position].Identifier {
		position -= len(ranks)
		ranks = w.identifiers.top.Finish()
		slots = w.content.names
	}
	if uint(position) >= uint(len(ranks)) || uint(ranks[position].Slot) >= uint(len(slots)) {
		return ContentProfile{}, false
	}
	return slots[ranks[position].Slot], true
}

func (w *HTTPRegionWorkspace) retainContent(slot, index int, v *PVec2x, st *ragel.StreamStats) {
	slots := &w.content.values
	meta := &w.views.fields[index]
	if meta.identifier {
		slots = &w.content.names
	}
	if slot == len(*slots) {
		*slots = append(*slots, ContentProfile{})
	}
	w.describeField(&(*slots)[slot], index, v, st)
}

func (w *HTTPRegionWorkspace) describeField(p *ContentProfile, index int, v *PVec2x, st *ragel.StreamStats) {
	if st != nil && w.refocus {
		*p = w.content.beforeRefocus
	} else if st != nil {
		*p = describeContent(w.engine, w.embed.sc, w.decodeLimit(), w.content.mode)
	} else {
		n := len(w.frame.batch.rawSlices[index])
		*p = ContentProfile{Mode: w.content.mode, Scalar: true, Bytes: n}
		switch {
		case n == 0:
		case v[DimNumericPurity] == 1:
			p.Shape = ShapeNumber
		case n <= 23:
			p.Shape = ShapeIdentifier
		case n == 36:
			p.Shape = ShapeUUID
		default:
			p.Shape = ShapeHex
		}
	}
	p.Mixed = w.views.fields[index].component == httpPair
}
