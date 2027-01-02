package secvec_tests

import (
	"github.com/yaklang/secvec"
)

func embedFastCleanNumeric(raw []byte) (v secvec.PVec2x) {
	projectScalar(raw, cleanNumber, &v)
	return
}

func embedFastCleanAlphaIdent(raw []byte) (v secvec.PVec2x) {
	projectScalar(raw, cleanIdent, &v)
	return
}

func embedFastCleanUUIDOrHex(raw []byte) (v secvec.PVec2x) {
	projectScalar(raw, cleanHex, &v)
	return
}

func projectScalar(raw []byte, kind scalarKind, v *secvec.PVec2x) {
	projectScalarCandidate(raw, kind, v, nil)
}

func projectScalarCandidate(raw []byte, kind scalarKind, v *secvec.PVec2x, p *secvec.ProjectionKeys) {
	f, _, _ := terminalValues(raw)
	scalarProjection(f, kind, v, p)
}

func projectDecimal(raw []byte, v *secvec.PVec2x) bool {
	if len(raw) > 4 {
		return false
	}
	return unsignedProjection(raw, v, nil)
}

func collectDecimalKeys(raw []byte, v *secvec.PVec2x, p *secvec.ProjectionKeys) bool {
	if len(raw) < 5 || len(raw) > maxPendingDecimal || p == nil {
		return false
	}
	return unsignedProjection(raw, v, p)
}
