//go:build !minirehs_regions

package secvec

// The standalone scanner commits both sketches directly to StreamStats.
type deferredSketch struct{}

func (deferredSketch) Write(*[SketchDimCount]float32, bool) bool { return false }
