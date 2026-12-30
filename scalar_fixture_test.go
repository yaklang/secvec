package secvec

// Offline fixtures supply a chosen class or an independent normalized
// spelling. The actual reader commits both sides during text recognition.
func projectHTTPScalarCandidate(raw []byte, k scalarKind, v *PVec2x, p *pendingSpectrum) {
	c := readScalarColumn(raw)
	c.commit(k, false, v, p)
}

func projectHTTPDelimitedTelemetryScalar(raw, norm []byte, pct int, v *PVec2x, p *pendingSpectrum) {
	c := readScalarColumn(raw)
	if pct != 0 {
		view := readScalarColumn(norm)
		c.selected, c.escapes = view.source.Distribution.Sketch, pct
	}
	c.commit(cleanDotTilde, true, v, p)
}
