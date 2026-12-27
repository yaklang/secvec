package secvec

type rollingGramKeys [maxPendingScalar - 2]uint32

func embedFastCleanNumeric(raw []byte) (v PVec2x) {
	projectScalar(raw, cleanNumber, &v)
	return
}

func embedFastCleanAlphaIdent(raw []byte) (v PVec2x) {
	projectScalar(raw, cleanIdent, &v)
	return
}

func embedFastCleanUUIDOrHex(raw []byte) (v PVec2x) {
	projectScalar(raw, cleanHex, &v)
	return
}

func projectScalar(raw []byte, kind scalarKind, v *PVec2x) {
	projectScalarCandidate(raw, kind, v, nil)
}

func projectScalarCandidate(raw []byte, kind scalarKind, v *PVec2x, p *pendingSpectrum) {
	t := readTerminal(raw)
	t.kind, t.admitted = kind, t.stats.Complete
	commitTerminal(&t, v, p)
}

func projectDecimal(raw []byte, v *PVec2x) bool {
	if len(raw) > 4 {
		return false
	}
	t := readTerminal(raw)
	if !t.decimal() {
		return false
	}
	*v = t.project(false)
	return true
}
func collectDecimalKeys(raw []byte, v *PVec2x, p *pendingSpectrum) bool {
	if len(raw) < 5 || len(raw) > maxPendingDecimal || p == nil || p.grams == nil {
		return false
	}
	t := readTerminal(raw)
	if !t.decimal() {
		return false
	}
	commitTerminal(&t, v, p)
	return true
}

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
