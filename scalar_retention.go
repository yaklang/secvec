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

// A retained scalar has no borrowed slice. It may outlive its field
// or the entire traversal, including all source storage.
func commitTerminal(t *terminal, v *PVec2x, p *pendingSpectrum) {
	*v = t.project(p != nil)
	if p != nil {
		*p = pendingSpectrum{}
		if t.stats.Width > 1 {
			p.n, p.packed, p.sketch = t.stats.Width, t.stats.Channels, t.stats.Sketch
		}
	}
}

func (c *scalarColumn) commit(kind scalarKind, listed bool, v *PVec2x, p *pendingSpectrum) {
	n := c.source.Distribution.Width
	packed, sketch := c.project(v, kind, listed, p != nil && n <= 256)
	if p != nil {
		*p = pendingSpectrum{}
		if n > 1 && n <= 256 {
			p.n, p.packed, p.sketch = n, packed, sketch
			p.normalized = listed && c.escapes > 0
		}
	}
}

type pendingSpectrum struct {
	sketch            [SketchDimCount]int16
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
