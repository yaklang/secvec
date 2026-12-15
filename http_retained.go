//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// A slot survives until eviction or final ranking. It owns all keys.
// A later batch may overwrite every byte in the originating lane.
type retainedSpectrum struct {
	packed uint64
	keys   scalarGramKeys
	n      uint16
	sum    uint8
	scalar bool
}

func (w *HTTPRegionWorkspace) saveSpectrum(slot int, v *PVec2x, st *ragel.StreamStats, p *pendingSpectrum) bool {
	if p.merge || p.n > 256 || st == nil && p.grams == nil {
		return false
	}
	if slot >= len(w.late) {
		w.late = append(w.late, make([]retainedSpectrum, slot+1-len(w.late))...)
	}
	r := &w.late[slot]
	if st == nil {
		r.scalar = true
		r.n, r.packed = uint16(p.n), p.packed
		copy(r.keys[:], p.grams[:p.n-2])
		return true
	}
	// The scanner has already normalized the selected view in a
	// single pass. Keep that result and only postpone the eight
	// Hadamard rows. As in projectSyntaxSpectrum, check the actual
	// number of transitions before interpreting the packed counts.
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
	projectViewSketch(v, st, p.normalized, nil)
	return true
}

func (r *retainedSpectrum) finish(v *[88]float32) {
	if r.scalar {
		p := pendingSpectrum{n: int(r.n), packed: r.packed, grams: &r.keys}
		p.finishScalar(v[:])
	} else if r.n > 1 {
		writePackedSpectrum(r.packed, int(r.sum), int(r.n)-1, v[TransitionDimStart:SketchDimStart])
	}
	*r = retainedSpectrum{}
}
