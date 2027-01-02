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

func isFileRefKeyName(name string) bool {
	switch name {
	case "file", "library", "library_path", "module", "module_path", "plugin", "plugin_path":
		return true
	}
	return false
}

// A remote file that has a loader-compatible type is contextual
// evidence only. Neither the share nor its extension alone suffices.
func networkLibrary(w *morpheme.Workspace) islandDecision {
	r := w.CompleteLayout()
	if !r.NetworkFile() {
		return islandDecision{}
	}
	a, _, _, ok := w.CompleteSymbolicField()
	if !ok || len(a) != r.Len() {
		return islandDecision{}
	}
	last := a[len(a)-1]
	if !w.IdentifierIsFold(last, "dll") && !w.IdentifierIsFold(last, "dylib") && !w.IdentifierIsFold(last, "so") {
		return islandDecision{}
	}
	lo, hi, view := r.TermSpan(0, r.Len())
	return islandDecision{start: lo, end: hi, decoded: view != morpheme.ViewRaw, contextual: true, structural: true, recover: true, family: ClassPathTraversal}
}
