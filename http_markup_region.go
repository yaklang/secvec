//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// A script block inside a plain parameter or escaped form value keeps
// its decoded origin only while the outer spelling stayed intact.
func (w *HTTPRegionWorkspace) captureMarkupRegion(index int, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts) {
	if st.BytesTotal < 16 || st.BytesTotal > 3*maxMarkupRegion || st.NullBytes != 0 {
		return
	}
	rawActive := acts.Register(ragel.TrackRaw, w.engine.regs.activeMarkup) != 0
	if !rawActive && st.URLEncBytes == 0 && st.Backslashes == 0 {
		return
	}
	f, m := w.frame.batch.slots[index], &w.views.fields[index]
	width := out.Width()
	opaque := f.loc == LocBody && m.container == httpOpaque && m.semanticValue() &&
		!m.fileContent && !m.filename && isFullFieldScanMeta(width, f, m, st)
	if m.literal || m.invalidEscapes != 0 || m.broken || m.conflict || m.truncated || m.overflow || m.component == httpPair || !opaque && !wholeScalarFieldMeta(width, f, m, st) {
		return
	}
	tr := ragel.TrackRaw
	if !rawActive {
		if width > 3*maxProofBytes {
			return
		}
		isURL := (f.loc == LocQuery || m.container == httpForm) && st.URLEncBytes > 0
		isJSON := !isURL && m.container == httpJSON && !w.legacyJSONStrings && st.Backslashes > 0
		if !isURL && !isJSON {
			return
		}
		if (st.RawByteMask[0]|st.NormByteMask[0])&(1<<'<') == 0 {
			if isURL && st.NestedLayers <= 1 && outLexBits(out, ragel.TrackRaw)&(1<<lexPct25) == 0 {
				return
			}
			if isJSON && st.HexUniEsc == 0 && !maskLetter(&st.RawByteMask, 'u') && !maskLetter(&st.RawByteMask, 'x') {
				return
			}
		}
		vs := ragel.ViewSpec{Kind: ragel.ViewJSON, MaxBytes: 3 * maxProofBytes}
		if isURL {
			vs = ragel.ViewSpec{Kind: ragel.ViewPercent, Percent: viewPctFormUTF8, MaxBytes: 3 * maxProofBytes}
		}
		mf, ok := out.EvalTagMarkupDoc(vs, httpMarkupDocPlan)
		if !ok || mf.ActiveRegionStart < 0 {
			return
		}
		tr = ragel.TrackDecoded
	}
	w.recordFieldProof(index, f.loc, HTTPBehaviorActiveMarkup, tr)
}
