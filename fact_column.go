package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/projector"
)

// scalarColumn is detached from the text reader. The source determines
// lengths and distributions, the selected view supplies the sketch.
type scalarColumn struct {
	source   ragel.ColumnFacts
	selected [SketchDimCount]int16
	escapes  int
}

func (c *scalarColumn) terminal() terminal {
	if c.source.Distribution.Width > maxPendingScalar {
		return terminal{}
	}
	return classifyTerminal(c.source.Terminal())
}

func (c *scalarColumn) window(symbols bool) ragel.SyntaxWindow {
	if !symbols {
		return ragel.SyntaxWindow{End: min(64, c.source.Distribution.Width)}
	}
	return c.source.Distribution.Syntax
}

func (c *scalarColumn) complete() bool {
	return c.source.Distribution.Complete
}

// project writes only from a committed source. A delayed vector retains
// integer totals. No gram key can be used to reconstruct the spelling.
func (c *scalarColumn) project(v *PVec2x, kind scalarKind, listed bool, delay bool) (packed uint64, sketch [SketchDimCount]int16) {
	d := &c.source.Distribution
	n := d.Width
	if !d.Complete || n == 0 || n > maxHTTPFastScalarBytes {
		return
	}
	compact := !listed && n <= maxPendingScalar && kind != cleanDotTilde && kind != cleanTimestamp
	packed = projectColumnSpectrum(v, d, delay)
	sketch = d.Sketch
	if listed && c.escapes != 0 {
		sketch = c.selected
	}
	if n < 3 || !delay {
		finishFactSketch((*[SketchDimCount]float32)(v[SketchDimStart:SketchDimStart+SketchDimCount]), sketch, n)
	}
	projector.ScalarFeatures((*[128]float32)(v), d, kind, c.source.Forms&fieldplan.ScalarBoolean != 0, compact, listed, c.escapes)
	return
}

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
