//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// Scalar slots retain only numeric projections. General tracks still
// own any delayed keys until eviction or final ranking.
// A later batch may overwrite every byte in the originating lane.
type retainedSpectrum struct {
	sketch [SketchDimCount]int16
	packed uint64
	kept   ragel.KeptSketch12
	n      uint16
	sum    uint8
	scalar bool
}

func (w *HTTPRegionWorkspace) saveSpectrum(slot int, v *PVec2x, st *ragel.StreamStats, p *pendingSpectrum) bool {
	if p.merge || p.n > 256 || st == nil && (p.n < 2 || p.deferred.Width() != 0) {
		return false
	}
	if slot >= len(w.late) {
		w.late = append(w.late, make([]retainedSpectrum, slot+1-len(w.late))...)
	}
	r := &w.late[slot]
	if st == nil {
		r.scalar = true
		r.n, r.packed = uint16(p.n), p.packed
		r.sketch = p.sketch
		return true
	}
	// Keep either the exact keys or the completed sketch of the
	// selected view. Check the actual number of transitions before
	// postponing the eight Hadamard rows.
	var packed uint64
	var sum int
	for i, c := range st.Trans {
		packed += hadamard36Packed[i] * uint64(c)
		sum += c
	}
	if uint(sum) > 255 {
		return false
	}
	r.n, r.packed, r.sum = uint16(p.n), packed, uint8(sum)
	// Large reductions must finish before the lane is recycled.
	if !p.deferred.Matches(p.normalized) || !p.deferred.Keep(&r.kept) {
		projectViewSketch(v, st, p.normalized, nil, p)
	}
	return true
}

func (r *retainedSpectrum) finish(v *[88]float32) {
	if r.scalar {
		p := pendingSpectrum{sketch: r.sketch, n: int(r.n), packed: r.packed}
		p.finishScalar(v[:])
	} else {
		r.kept.Write((*[SketchDimCount]float32)(v[SketchDimStart:]))
		if r.n > 1 {
			writePackedSpectrum(r.packed, int(r.sum), int(r.n)-1, v[TransitionDimStart:SketchDimStart])
		}
	}
	*r = retainedSpectrum{}
}
