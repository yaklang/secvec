//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// Only the declared container may supply the outer quoting layer. The
// request reader will handle any escaping inside individual arguments.
func (w *HTTPRegionWorkspace) captureRequestRecord(index int, f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch) {
	st := &sc.Stats
	if m.literal || st.BytesTotal < 18 || st.BytesTotal > 3*maxProofBytes || st.NullBytes != 0 || st.BidiMarkHits != 0 {
		return
	}
	raw := w.frame.batch.rawSlices[index]
	if !wholeHTTPArgument(raw, f, m, st) {
		return
	}
	b := raw
	tr := ragel.TrackRaw
	var buf [3 * maxProofBytes]byte
	var ok bool
	switch {
	case (f.loc == LocQuery || m.container == httpForm) && (st.URLEncBytes != 0 || st.QueryPlusDecoded):
		b, ok = singlePercentDecodeUTF8(raw, true, buf[:0])
		if !ok {
			return
		}
		tr = ragel.TrackDecoded
	case m.container == httpJSON && st.Backslashes > 0 && !w.legacyJSONStrings:
		b, ok = decodeJSONField(raw, buf[:0], false)
		if !ok {
			return
		}
		tr = ragel.TrackDecoded
	}
	p := requestRecordProof(b)
	if p.decoded {
		tr = ragel.TrackDecoded
	}
	if beh := p.behavior(); beh != 0 {
		w.recordFieldProof(index, f.loc, beh, tr)
	}
}
