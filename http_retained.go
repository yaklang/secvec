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

func (w *HTTPRegionWorkspace) saveSpectrum(slot int, v *PVec2x, st *ragel.StreamStats, p *pendingSpectrum) bool {
	if p.merge || p.n > 504 || st == nil && (p.n < 2 || p.n > 256 || p.deferred.Width() != 0) {
		return false
	}
	if slot >= len(w.late) {
		w.late = append(w.late, make([]retainedSpectrum, slot+1-len(w.late))...)
	}
	r := &w.late[slot]
	if st == nil {
		r.scalar = true
		r.hasTrans = false
		r.n, r.packed = uint16(p.n), p.packed
		r.sum = uint8(p.n - 1)
		r.sketch = p.sketch
		return true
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
	return true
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
