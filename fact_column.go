package secvec

import (
	"github.com/yaklang/minirehs/ragel"
)

func projectColumnSpectrum(v *PVec2x, d *ragel.Distribution, delay bool) (packed uint64) {
	n := d.Width
	if n > 1 {
		v[DimShannonEntropy] = clampScalar01(d.Entropy / 8)
		if n <= 256 {
			for k, x := range d.Channels {
				packed |= uint64(x) << (8 * k)
			}
			if !delay {
				writePackedSpectrum(packed, n-1, n-1, v[TransitionDimStart:SketchDimStart])
			}
		} else {
			scale := 1.5 / float64(n-1)
			for k, x := range d.Channels {
				value := float64(2*int(x)-(n-1)) * scale
				v[TransitionDimStart+k] = float32(min(1., max(-1., value)))
			}
		}
	}

	return
}
