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
		b, ok = w.fieldViews(m).json(raw, buf[:0], false)
		if !ok {
			b, ok = decodeJSONKeepUploadEscapes(raw, buf[:0])
		}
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

func decodeJSONKeepUploadEscapes(raw, dst []byte) ([]byte, bool) {
	if cap(dst) < len(raw) {
		if len(raw) > 3*maxProofBytes {
			return nil, false
		}
		dst = make([]byte, 0, len(raw))
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			dst = append(dst, raw[i])
			continue
		}
		if i+1 >= len(raw) {
			return nil, false
		}
		i++
		switch raw[i] {
		case '"', '\\', '/':
			dst = append(dst, raw[i])
		case 'b':
			dst = append(dst, '\b')
		case 'f':
			dst = append(dst, '\f')
		case 'n':
			dst = append(dst, '\n')
		case 'r':
			dst = append(dst, '\r')
		case 't':
			dst = append(dst, '\t')
		case 'u':
			if i+4 >= len(raw) || !isHexChar(raw[i+1]) || !isHexChar(raw[i+2]) || !isHexChar(raw[i+3]) || !isHexChar(raw[i+4]) {
				return nil, false
			}
			hi := (decodeHexNibble(raw[i+1]) << 4) | decodeHexNibble(raw[i+2])
			lo := (decodeHexNibble(raw[i+3]) << 4) | decodeHexNibble(raw[i+4])
			cp := (uint16(hi) << 8) | uint16(lo)
			i += 4
			if cp == 0 {
				dst = append(dst, '%', '0', '0')
				continue
			}
			if cp >= 0xd800 && cp <= 0xdbff && i+6 < len(raw) && raw[i+1] == '\\' && raw[i+2] == 'u' &&
				isHexChar(raw[i+3]) && isHexChar(raw[i+4]) && isHexChar(raw[i+5]) && isHexChar(raw[i+6]) {
				hi2 := (decodeHexNibble(raw[i+3]) << 4) | decodeHexNibble(raw[i+4])
				lo2 := (decodeHexNibble(raw[i+5]) << 4) | decodeHexNibble(raw[i+6])
				cp2 := (uint16(hi2) << 8) | uint16(lo2)
				if cp2 >= 0xdc00 && cp2 <= 0xdfff {
					r := 0x10000 + ((rune(cp)-0xd800)<<10 | (rune(cp2) - 0xdc00))
					dst = append(dst, byte(0xf0|(r>>18)), byte(0x80|((r>>12)&0x3f)), byte(0x80|((r>>6)&0x3f)), byte(0x80|(r&0x3f)))
					i += 6
					continue
				}
			}
			if cp < 0x80 {
				dst = append(dst, byte(cp))
			} else if cp < 0x800 {
				dst = append(dst, byte(0xc0|(cp>>6)), byte(0x80|(cp&0x3f)))
			} else {
				dst = append(dst, byte(0xe0|(cp>>12)), byte(0x80|((cp>>6)&0x3f)), byte(0x80|(cp&0x3f)))
			}
		default:
			return nil, false
		}
	}
	return dst, true
}
