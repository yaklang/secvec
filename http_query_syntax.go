//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// Directory queries and structured filter objects require a closed,
// intact parameter spelling before disabling downstream prose exceptions.
func (w *HTTPRegionWorkspace) captureQuerySyntax(index int, f httpParamRef, m *httpFieldMeta, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts) bool {
	rawWidth := out.Width()
	if rawWidth < 4 || rawWidth > 3072 || m.literal || !wholeHTTPArgumentMeta(rawWidth, f, m, st) || st.NullBytes != 0 || st.NestedLayers > 1 || st.BidiMarkHits != 0 {
		return false
	}
	vs := ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: 3072}
	tr := ragel.TrackRaw
	switch {
	case (st.URLEncBytes != 0 || st.QueryPlusDecoded || maskHas(&st.RawByteMask, '+')) && (f.loc == LocQuery || m.container == httpForm):
		vs = ragel.ViewSpec{Kind: ragel.ViewPercent, Percent: viewPctFormUTF8, MaxBytes: 3072}
		tr = ragel.TrackDecoded
	case m.container == httpJSON && st.Backslashes != 0 && !w.legacyJSONStrings:
		vs = ragel.ViewSpec{Kind: ragel.ViewJSON, MaxBytes: 3072}
		tr = ragel.TrackDecoded
	}
	checkFold := st.HighBytes > 0 || st.NormHighBytes > 0 || tr == ragel.TrackDecoded
	df, ok := out.EvalFilterExpr(vs, scalarFoldPlan, checkFold, httpDirFilterSpec)
	if !ok && vs.Kind == ragel.ViewJSON {
		tr = ragel.TrackRaw
		df, ok = out.EvalFilterExpr(ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: 3072}, scalarFoldPlan, checkFold, httpDirFilterSpec)
	}
	if !ok {
		return false
	}
	hasNormHigh := false
	if tr == ragel.TrackRaw && st.NormHighBytes > 0 && st.HasDecoded && acts.Available(ragel.TrackDecoded) {
		if dfDec, okDec := out.EvalFilterExpr(ragel.ViewSpec{Kind: ragel.ViewDecoded, MaxBytes: 3072}, scalarFoldPlan, true, httpDirFilterSpec); okDec {
			hasNormHigh = dfDec.HasUnbalancedParen || dfDec.HasFoldedParen
		}
	}
	if df.HasScalarMaskHit {
		w.recordFieldProof(index, f.loc, HTTPBehaviorQueryOperator, tr)
		return true
	}
	mask0 := st.RawByteMask[0] | st.NormByteMask[0]
	first := st.RawTrim.FirstByte
	if tr == ragel.TrackDecoded && st.NormLen > 0 {
		first = st.NormTrim.FirstByte
	}
	object := (mask0&(1<<'$'|1<<':') == 1<<'$'|1<<':' && first == '{') || df.ClosedJSONObject
	if object && !identityTarget(argumentMember(unsafeStrBytes(f.name))) {
		if df.HasFlaggedJSONOp || df.HasScopedParentOp {
			w.recordFieldProof(index, f.loc, HTTPBehaviorQueryOperator, tr)
			return true
		}
		if df.ClosedSafeJSONObject {
			m.closedSearch = true
			return true
		}
	}
	if df.HasUnbalancedParen {
		w.recordFieldProof(index, f.loc, HTTPBehaviorQueryOperator, tr)
		return true
	}
	if checkFold && (df.HasFoldedParen || hasNormHigh) {
		w.recordFieldProof(index, f.loc, HTTPBehaviorQueryOperator, ragel.TrackDecoded)
		return true
	}
	if eqFoldASCII(unsafeStrBytes(f.name), "filter") || eqFoldASCII(unsafeStrBytes(f.name), "ldapFilter") || eqFoldASCII(unsafeStrBytes(f.name), "ldap_filter") {
		m.closedSearch = df.ClosedRFC4515
	}
	return m.closedSearch
}
