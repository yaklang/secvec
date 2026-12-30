//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// Scalar slots retain only numeric projections. General tracks retain
// the selected signed bucket totals until eviction or final ranking.
// A later batch may overwrite every byte in the originating lane.
type retainedSpectrum struct {
	sketch   [SketchDimCount]int16
	trans    [TransitionDimCount]float32
	packed   uint64
	kept     ragel.KeptSketch12
	n        uint16
	sum      uint8
	scalar   bool
	hasTrans bool
}

func (p *pendingSpectrum) retainable(st *ragel.StreamStats) bool {
	return !p.merge && p.n <= 504 && (st != nil || p.n >= 2 && p.n <= 256 && p.deferred.Width() == 0)
}

func (w *HTTPRegionWorkspace) saveSpectrum(slot int, v *PVec2x, st *ragel.StreamStats, p *pendingSpectrum) bool {
	if !p.retainable(st) {
		return false
	}
	if slot >= len(w.late) {
		w.late = append(w.late, make([]retainedSpectrum, slot+1-len(w.late))...)
	}

	w.late[slot].capture(v, st, p)
	return true
}

func (r *retainedSpectrum) capture(v *PVec2x, st *ragel.StreamStats, p *pendingSpectrum) {
	if st == nil {
		r.scalar = true
		r.hasTrans = false
		r.n, r.packed = uint16(p.n), p.packed
		r.sum = uint8(p.n - 1)
		r.sketch = p.sketch
		return
	}
	// Keep either the signed bucket totals or the completed sketch of the
	// selected view. Check the actual number of transitions before
	// postponing the eight Hadamard rows.
	var packed uint64
	var sum int
	for i := range st.Trans {
		c := st.Trans[i]
		packed += hadamard36Packed[i] * uint64(c)
		sum += c
	}
	r.scalar = false
	r.n = uint16(p.n)
	if uint(sum) <= 255 {
		r.hasTrans = false
		r.packed, r.sum = packed, uint8(sum)
	} else {
		r.hasTrans = true
		projectSyntaxSpectrum(&st.Trans, p.n-1, nil, r.trans[:])
	}
	// Large reductions must finish before the lane is recycled.
	if !p.deferred.KeepView(&r.kept, p.normalized) {
		// A replacement can already have final coordinates. Never let an
		// earlier candidate overwrite those coordinates at Finish.
		r.kept = ragel.KeptSketch12{}
		projectViewSketch(v, st, p.normalized, nil, p)
	}
}

func (r *retainedSpectrum) finish(v *[88]float32) {
	// saveSpectrum bounds the transition count for both representations.
	if r.n > 1 {
		if r.hasTrans {
			copy(v[TransitionDimStart:SketchDimStart], r.trans[:])
		} else {
			writePackedSpectrum(r.packed, int(r.sum), int(r.n)-1, v[TransitionDimStart:SketchDimStart])
		}
	}
	dst := (*[SketchDimCount]float32)(v[SketchDimStart:])
	if r.scalar {
		if r.n >= 3 {
			finishFactSketch(dst, r.sketch, int(r.n))
		}
	} else {
		r.kept.Write(dst)
	}
	*r = retainedSpectrum{}
}

// ProjectionBounds reports the limits of the compiled feature projections.
type ProjectionBounds struct {
	Decimal, Terminal, Raw, Packed int
}

func HTTPProjectionBounds() ProjectionBounds {
	return ProjectionBounds{Decimal: maxPendingDecimal, Terminal: maxPendingScalar, Raw: maxPendingRaw, Packed: maxPackedRegion}
}

// FeatureRetention describes the lifetime of delayed numeric projections.
// FirstLive is -1 once every slot has been consumed or cleared.
type FeatureRetention struct {
	Deferred         bool
	Slots, FirstLive int
}

func (w *HTTPRegionWorkspace) FeatureRetention() (r FeatureRetention) {
	r.FirstLive = -1
	if w == nil {
		return r
	}
	r.Deferred, r.Slots = w.delayKeys, len(w.late)
	for i := range w.late {
		if w.late[i] != (retainedSpectrum{}) {
			r.FirstLive = i
			break
		}
	}
	return r
}

func (p *ProjectionKeys) pending() pendingSpectrum {
	return pendingSpectrum{n: p.Width, normalized: p.Normalized, merge: p.Merge, deferred: p.View, packed: p.Channels, sketch: p.Sketch}
}

// Finish adds the outstanding features before the source lane is reset.
// A nil statistics argument selects the detached scalar representation.
func (p *ProjectionKeys) Finish(v *PVec2x, stats *ragel.StreamStats) bool {
	if p == nil || v == nil || p.Width < 1 || p.Width > maxPackedRegion || stats == nil && (p.Width > 256 || p.Normalized || p.Merge || p.View.Width() != 0) {
		return false
	}
	src := p.pending()
	src.finish(v, stats)
	*p = ProjectionKeys{}
	return true
}

// RetainedProjection owns one detached set of selected features. It holds
// no pointer to the scanner or to the original input.
type RetainedProjection struct{ slot retainedSpectrum }

// Keep moves an eligible result into the slot. A rejected transfer leaves
// both arguments untouched. Large reductions can be written directly to v.
func (r *RetainedProjection) Keep(v *PVec2x, stats *ragel.StreamStats, p *ProjectionKeys) bool {
	if r == nil || p == nil || v == nil || p.Width <= 0 || stats == nil && p.Normalized {
		return false
	}
	src := p.pending()
	if !src.retainable(stats) {
		return false
	}
	r.slot.capture(v, stats, &src)
	return true
}

// Finish writes the retained coordinates and clears the slot.
func (r *RetainedProjection) Finish(v *[88]float32) bool {
	if r == nil || v == nil || r.slot.n == 0 {
		return false
	}
	r.slot.finish(v)
	return true
}

// ObserveDecimal accumulates the aggregate coordinates of a projected
// short decimal parameter, using the same path as a selected field.
func (g *HTTPGlobalVector) ObserveDecimal(v *PVec2x) {
	if g != nil && v != nil {
		g.observeDecimal(v)
	}
}
