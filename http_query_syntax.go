//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// A well-formed search can only explain risk in its own filter slot.
// Require the whole value and the declared transport representation.
// Compatibility folding may strengthen evidence but cannot clear it.
func (w *HTTPRegionWorkspace) captureQuerySyntax(index int, f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch) bool {
	return w.captureQuerySyntaxView(index, f, m, &sc.Stats, sc)
}

func (w *HTTPRegionWorkspace) captureQuerySyntaxStats(index int, f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats) bool {
	return w.captureQuerySyntaxView(index, f, m, st, nil)
}
func (w *HTTPRegionWorkspace) captureQuerySyntaxView(index int, f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats, sc *ragel.Scratch) bool {
	const syntax = 1<<'(' | 1<<')' | 1<<'='
	mask0 := st.RawByteMask[0] | st.NormByteMask[0]
	object := mask0&(1<<'$'|1<<':') == 1<<'$'|1<<':'
	ldapEsc := st.Backslashes != 0 && mask0&(1<<'*'|1<<'=') != 0 || mask0&((1<<')')|(1<<'*')|(1<<'=')) == (1<<')')|(1<<'*')|(1<<'=')
	if !object && !ldapEsc && mask0&syntax != syntax && st.HighBytes == 0 {
		return false
	}
	raw := w.frame.batch.rawSlices[index]
	if len(raw) < 4 || len(raw) > 3072 || m.literal || !wholeHTTPArgument(raw, f, m, st) || st.NullBytes != 0 || st.NestedLayers > 1 || st.BidiMarkHits != 0 {
		return false
	}
	b, tr := raw, ragel.TrackRaw
	var buf [3072]byte
	if (st.URLEncBytes != 0 || st.QueryPlusDecoded) && (f.loc == LocQuery || m.container == httpForm) {
		view, ok := w.fieldViews(m).text(raw, st, sc, true, buf[:0])
		if !ok {
			return false
		}
		b, tr = view, ragel.TrackDecoded
	} else if m.container == httpJSON && st.Backslashes != 0 && !w.legacyJSONStrings {
		if view, ok := w.fieldViews(m).json(raw, buf[:0], false); ok {
			b, tr = view, ragel.TrackDecoded
		}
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
	if st.HighBytes > 0 || st.NormHighBytes > 0 || tr == ragel.TrackDecoded {
		var folded [maxNumericView]byte
		if n := foldScalarSyntax(b, &folded, false); n != 0 {
			fb := trimScalar(folded[:n])
			if directoryTransition(fb) || directoryFoldedWildcard(fb) {
				w.recordFieldProof(index, f.loc, HTTPBehaviorQueryOperator, ragel.TrackDecoded)
				return true
			}
		}
	}
	if eqFoldASCII([]byte(f.name), "filter") || eqFoldASCII([]byte(f.name), "ldapFilter") || eqFoldASCII([]byte(f.name), "ldap_filter") {
		m.closedSearch = closedDirectorySearch(b)
	}
	return m.closedSearch
}
