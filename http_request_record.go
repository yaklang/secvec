//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// Only the declared container may supply the outer quoting layer. The
// request reader will handle any escaping inside individual arguments.
func (w *HTTPRegionWorkspace) captureRequestRecord(index int, f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch) {
	st := &sc.Stats
	if m.literal || m.markdown || eqFoldASCII([]byte(f.name), "markdown") || st.BytesTotal < 14 || st.BytesTotal > 3*maxProofBytes || st.RawByteMask[0]&1 != 0 {
		return
	}
	raw := w.frame.batch.rawSlices[index]
	if (st.RawByteMask[0]&1 != 0 || st.BidiMarkHits != 0) && !hasToken(raw, "filename") &&
		!hasToken(raw, "upload") && !hasToken(raw, "multipart") {
		return
	}
	plainBody := f.loc == LocBody && m.container == httpOpaque && m.plainText && m.invalidEscapes == 0 && isFullFieldScan(raw, f, m, st)
	jsonRecord := f.loc == LocBody && m.container == httpJSON && wholeScalarField(raw, f, m, st)
	if !plainBody && !jsonRecord && !wholeHTTPArgument(raw, f, m, st) {
		return
	}
	b := raw
	tr := ragel.TrackRaw
	var buf [3 * maxProofBytes]byte
	var ok bool
	switch {
	case (f.loc == LocQuery || m.container == httpForm) && (st.URLEncBytes != 0 || st.QueryPlusDecoded):
		b, ok = w.fieldViews(m).text(raw, st, sc, true, buf[:0])
		if !ok && st.NullBytes != 0 && len(raw) <= len(buf) {
			b, _, ok = w.fieldViews(m).percent(raw, st, sc, true, false)
		}
		if !ok {
			return
		}
		tr = ragel.TrackDecoded
	case m.container == httpJSON && (st.Backslashes > 0 || maskHas(&st.RawByteMask, '\\')) && !w.legacyJSONStrings:
		b, _, ok = w.fieldViews(m).jsonRecord(raw, buf[:0])
		if !ok {
			return
		}
		tr = ragel.TrackDecoded
	}
	// The fallbacks retain priority over the protocol decision that
	// was deferred to a complete morpheme envelope.
	var deferred scalarProof
	p := requestRecordDecision(b, &deferred)
	p = p.withDeferredProtocol(deferred, w.frame.batch.stats.Incomplete, len(b), tr)
	if p.decoded {
		tr = ragel.TrackDecoded
	}
	if beh := p.behavior(); beh != 0 {
		w.recordFieldProof(index, f.loc, beh, tr)
	}
}

func (p recordMatch) withDeferredProtocol(deferred scalarProof, incomplete bool, size int, tr ragel.TrackKind) recordMatch {
	if p.family == "" && incomplete && deferred.family != "" {
		return recordMatch{deferred, 0, size, tr == ragel.TrackDecoded}
	}
	return p
}
