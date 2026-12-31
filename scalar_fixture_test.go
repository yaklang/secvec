package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/projector"
)

// The fixture chooses the class and supplies the independent spelling.
// Column statistics and all vector coordinates come from the production
// subscriptions and projectors. No source is available to a delayed read.
func argumentContractColumn(raw []byte) ragel.ColumnFacts {
	c, ok := fieldplan.WideColumn().ProjectColumn(ragel.FlowContent, raw)
	if !ok || !c.Distribution.Complete || c.Distribution.Width != len(raw) {
		panic("scalar fixture: unobserved column")
	}
	return c
}

func projectHTTPScalarCandidate(raw []byte, k scalarKind, v *PVec2x, p *pendingSpectrum) {
	c := argumentContractColumn(raw)
	f := c.Terminal()
	if values, ok := projector.Scalar(f.Rollup, k, f.Forms&fieldplan.ScalarBoolean != 0, p != nil); ok {
		*v = values
		if p != nil {
			p.n, p.packed, p.sketch = f.Rollup.Width, f.Rollup.Channels, f.Rollup.Sketch
		}
		return
	}
	argumentContractScalar(c, c.Distribution.Sketch, k, false, 0, v, p)
}

func projectHTTPDelimitedTelemetryScalar(raw, norm []byte, pct int, v *PVec2x, p *pendingSpectrum) {
	c := argumentContractColumn(raw)
	sketch := c.Distribution.Sketch
	if pct != 0 {
		sketch = argumentContractColumn(norm).Distribution.Sketch
	}
	argumentContractScalar(c, sketch, cleanDotTilde, true, pct, v, p)
}

func argumentContractScalar(c ragel.ColumnFacts, sketch [SketchDimCount]int16, kind scalarKind, listed bool, escapes int, v *PVec2x, p *pendingSpectrum) {
	d := &c.Distribution
	projector.ScalarFeatures((*[128]float32)(v), d, kind, c.Forms&fieldplan.ScalarBoolean != 0, false, listed, escapes)
	packed := projectColumnSpectrum(v, d, p != nil)
	if p != nil {
		p.n, p.packed, p.sketch = d.Width, packed, sketch
		return
	}
	finishFactSketch((*[SketchDimCount]float32)(v[SketchDimStart:]), sketch, d.Width)
}
