package secvec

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
