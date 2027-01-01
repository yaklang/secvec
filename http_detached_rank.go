//go:build minirehs_regions

package secvec

type ProjectionStats struct{ Fields, Bytes, Recovered int }

// ProjectionStats counts tickets consumed without a byte lane. It is
// intentionally separate from logical observations and verdicts.
func (w *HTTPRegionWorkspace) ProjectionStats() ProjectionStats { return w.projectionStats }
