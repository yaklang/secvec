package secvec

import "github.com/yaklang/minirehs/ragel"

// ProjectionKeys describes a committed, possibly deferred projection.
// A deferred view is borrowed until the originating lane is reused.
// For a scalar, Channels and Sketch are detached and View must be empty.
type ProjectionKeys struct {
	Width             int
	Normalized, Merge bool
	View              ragel.DeferredSketch12
	Channels          uint64
	Sketch            [SketchDimCount]int16
}

type pendingSpectrum struct {
	sketch            [SketchDimCount]int16
	sketchTmp         [SketchDimCount]float32
	packed            uint64
	n                 int
	normalized, merge bool
	deferred          deferredSketch
}

func (p *pendingSpectrum) finishScalar(v []float32) {
	n := p.n
	if n > 1 && n <= 256 {
		writePackedSpectrum(p.packed, n-1, n-1, v[TransitionDimStart:SketchDimStart])
	}
	if n < 3 {
		return
	}
	dst := (*[SketchDimCount]float32)(v[SketchDimStart : SketchDimStart+SketchDimCount])
	finishFactSketch(dst, p.sketch, n)
}
