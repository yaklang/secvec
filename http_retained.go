//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// A slot survives until eviction or final ranking. It owns all keys.
// A later batch may overwrite every byte in the originating lane.
type retainedSpectrum struct {
	folded         bool
	sketch         [SketchDimCount]int16
	packed         uint64
	keys           [128 - 2]uint32
	keyCount       uint8
	n              uint16
	packedKeyBytes uint16 // selected view can be shorter than raw n
	sum            uint8
	scalar         bool
}

func (w *HTTPRegionWorkspace) saveSpectrum(slot int, v *PVec2x, st *ragel.StreamStats, p *pendingSpectrum) bool {
	if p.merge || p.n > 256 || st == nil && !p.folded && p.grams == nil {
		return false
	}
	if slot >= len(w.late) {
		w.late = append(w.late, make([]retainedSpectrum, slot+1-len(w.late))...)
	}
	r := &w.late[slot]
	if st == nil {
		r.scalar = true
		r.n, r.packed = uint16(p.n), p.packed
		if p.folded {
			r.folded = true
			r.sketch = p.sketch
			return true
		}
		if p.packedKeyBytes != 0 {
			if len(p.grams) > len(r.keys) {
				return false
			}
			r.packedKeyBytes = p.packedKeyBytes
			r.keyCount = uint8(copy(r.keys[:], p.grams))
		} else {
			copy(r.keys[:], p.grams[:p.n-2])
		}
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
	if p.normalized == p.normalizedKeys && len(p.grams) != 0 {
		// Do not grow all K slots to the lane limit. A longer candidate
		// that survives ranking has to finish before its lane is reused.
		if len(p.grams) > len(r.keys) {
			projectRegionGrams((*[SketchDimCount]float32)(v[SketchDimStart:]), p.grams, p.packedKeyBytes)
		} else {
			r.packedKeyBytes = p.packedKeyBytes
			r.keyCount = uint8(copy(r.keys[:], p.grams))
		}
	} else {
		projectViewSketch(v, st, p.normalized, nil, nil)
	}
	return true
}

func (r *retainedSpectrum) finish(v *[88]float32) {
	if r.scalar {
		p := pendingSpectrum{folded: r.folded, sketch: r.sketch, n: int(r.n), packed: r.packed, packedKeyBytes: r.packedKeyBytes, grams: r.keys[:]}
		if r.packedKeyBytes != 0 {
			p.grams = r.keys[:r.keyCount]
		}
		p.finishScalar(v[:])
	} else {
		if r.keyCount > 0 {
			projectRegionGrams((*[SketchDimCount]float32)(v[SketchDimStart:]), r.keys[:r.keyCount], r.packedKeyBytes)
		}
		if r.n > 1 {
			writePackedSpectrum(r.packed, int(r.sum), int(r.n)-1, v[TransitionDimStart:SketchDimStart])
		}
	}
	*r = retainedSpectrum{}
}
