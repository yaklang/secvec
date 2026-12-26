//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
)

// The role comes from the current parameter, not a nearby field or
// an occurrence inside the string. Do not infer a loader from a URL,
// navigation, message or generic search parameter.
func fileReferenceInput(f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats) bool {
	switch f.name {
	case "file", "library", "library_path", "module", "module_path", "plugin", "plugin_path":
	default:
		return false
	}
	if (f.loc != LocQuery && m.container != httpForm && m.container != httpJSON) ||
		m.copies != 0 || m.markdown || m.plainText || !declaredRecord(f, m, st) || st.HasFences || st.BytesTotal > 3*morpheme.MaxLayoutBytes {
		return false
	}
	return st.RawTrim.FirstByte == '\\' || st.HasDecoded && st.NormTrim.FirstByte == '\\'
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
