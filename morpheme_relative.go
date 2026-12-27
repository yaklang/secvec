package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
)

// A possible width-folded separator on a compact relative value.
// All topology and ownership checks run on the retained terms.
func relativeShape(st *ragel.StreamStats) bool {
	if st.HasFences || st.BytesTotal > maxProofBytes || st.NullBytes != 0 {
		return false
	}
	return st.RawTrim.FirstByte == '.' && (st.HighBytes > 0 || st.HexUniEsc > 0) ||
		st.HasDecoded && st.NormTrim.FirstByte == '.' && (st.NormHighBytes > 0 || st.EvasionUnicodeHits > 0)
}

func relativeDecision(w *morpheme.Workspace, outer morpheme.TransformMask) islandDecision {
	p, ok := w.CompleteRelativePath()
	if !ok || (p.SeparatorTransform|outer)&morpheme.TransformUnicodeCompat == 0 || p.Parents < 2 || p.Names < 2 {
		return islandDecision{}
	}
	// The consuming route may preserve distinct Unicode separators.
	return islandDecision{start: p.RawStart, end: p.RawEnd, decoded: true, recover: true, contextual: true, structural: true, family: ClassPathTraversal}
}
