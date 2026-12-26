//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// An HTML code block can make the whole field appear fenced. Keep the
// independent tag proof outside it, with no inherited blocking basis.
// Replay only the field's transport syntax: decoding HTML entities here
// would turn examples into live tags before their context is known.
func (w *HTTPRegionWorkspace) captureMarkupRegion(index int, sc *ragel.Scratch) {
	st := &sc.Stats
	if st.BytesTotal < 16 || st.BytesTotal > 3*maxMarkupRegion || st.NullBytes != 0 {
		return
	}
	rawActive := sc.TrackReg(ragel.TrackRaw, w.engine.regs.activeMarkup) != 0
	if !rawActive && st.URLEncBytes == 0 && st.Backslashes == 0 {
		return
	}
	f, m, raw := w.frame.batch.slots[index], &w.views.fields[index], w.frame.batch.rawSlices[index]
	opaque := f.loc == LocBody && m.container == httpOpaque && m.semanticValue() &&
		!m.fileContent && !m.filename && isFullFieldScan(raw, f, m, st)
	if m.literal || m.invalidEscapes != 0 || m.broken || m.conflict || m.truncated || m.overflow || m.component == httpPair || !opaque && !wholeScalarField(raw, f, m, st) {
		return
	}
	tr := ragel.TrackRaw
	if !rawActive {
		if len(raw) > 3*maxProofBytes {
			return
		}
		isURL := (f.loc == LocQuery || m.container == httpForm) && st.URLEncBytes > 0 && (browserRegionPrefix(raw) || sliceHasPrefixASCII(raw, "%3c"))
		isJSON := !isURL && m.container == httpJSON && !w.legacyJSONStrings && st.Backslashes > 0 && (browserRegionPrefix(raw) || sliceHasPrefixASCII(raw, "\\u003c"))
		if !isURL && !isJSON {
			return
		}
		var buf [3 * maxProofBytes]byte
		var b []byte
		var ok bool
		if isURL {
			b, ok = w.fieldViews(m).text(raw, st, sc, true, buf[:0])
		} else {
			b, ok = w.fieldViews(m).json(raw, buf[:0], false)
		}
		if !ok {
			return
		}
		if _, end := activeMarkupRegion(b); end == 0 {
			return
		}
		tr = ragel.TrackDecoded
	}
	w.recordFieldProof(index, f.loc, HTTPBehaviorActiveMarkup, tr)
}
