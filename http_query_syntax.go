//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// A well-formed search can only explain risk in its own filter slot.
// Require the whole value and the declared transport representation.
// Compatibility folding may strengthen evidence but cannot clear it.
func (w *HTTPRegionWorkspace) captureQuerySyntax(index int, f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch) bool {
	st := &sc.Stats
	const syntax = 1<<'(' | 1<<')' | 1<<'='
	object := (st.RawByteMask[0]|st.NormByteMask[0])&(1<<'$'|1<<':') == 1<<'$'|1<<':'
	if !object && (st.RawByteMask[0]|st.NormByteMask[0])&syntax != syntax && st.HighBytes == 0 {
		return false
	}
	raw := w.frame.batch.rawSlices[index]
	if len(raw) < 7 || len(raw) > 3072 || m.literal || !wholeHTTPArgument(raw, f, m, st) || st.NullBytes != 0 || st.NestedLayers > 1 || st.BidiMarkHits != 0 {
		return false
	}
	b, tr := raw, ragel.TrackRaw
	var buf [3072]byte
	if (st.URLEncBytes != 0 || st.QueryPlusDecoded) && (f.loc == LocQuery || m.container == httpForm) {
		view, ok := singlePercentDecodeUTF8(raw, true, buf[:0])
		if !ok {
			return false
		}
		b, tr = view, ragel.TrackDecoded
	}
	b = trimScalar(b)
	if object && len(b) > 0 && b[0] == '{' && !identityTarget(argumentMember([]byte(f.name))) {
		_, m.closedSearch = analyzeArgument(b)
		return m.closedSearch
	}
	if directoryTransition(b) {
		w.recordFieldProof(index, f.loc, HTTPBehaviorQueryOperator, tr)
		return true
	}
	if st.HighBytes > 0 || st.NormHighBytes > 0 {
		var folded [maxNumericView]byte
		if n := foldScalarSyntax(b, &folded, false); n != 0 && directoryTransition(trimScalar(folded[:n])) {
			w.recordFieldProof(index, f.loc, HTTPBehaviorQueryOperator, ragel.TrackDecoded)
			return true
		}
	}
	if eqFoldASCII([]byte(f.name), "filter") || eqFoldASCII([]byte(f.name), "ldapFilter") || eqFoldASCII([]byte(f.name), "ldap_filter") {
		m.closedSearch = closedDirectorySearch(b)
	}
	return m.closedSearch
}
