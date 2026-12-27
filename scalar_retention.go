package secvec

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
