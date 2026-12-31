package secvec

import "github.com/yaklang/minirehs/ragel"

// An incomplete outer envelope may own a protocol witness. An already
// located inner match always keeps its original coordinates and view.
func (m recordMatch) resolveProtocol(p scalarProof, incomplete bool, width int, tr ragel.TrackKind) recordMatch {
	if m.family != "" || !incomplete || p.family == "" || width <= 0 || (tr != ragel.TrackRaw && tr != ragel.TrackDecoded) {
		return m
	}
	return recordMatch{scalarProof: p, end: width, decoded: tr == ragel.TrackDecoded}
}
