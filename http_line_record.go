//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// A data interpretation is limited to a complete, ordinary application
// field. A header, filename or actual file body cannot claim this role.
func verifiedLineRecord(raw []byte, f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch) bool {
	st := &sc.Stats
	if len(raw) > 3*maxProofBytes || len(raw) < 6 || (f.loc != LocBody && f.loc != LocQuery) || m.literal ||
		!wholeHTTPArgument(raw, f, m, st) || st.HasFences || st.BidiMarkHits != 0 || st.NullBytes != 0 || !st.ValidUTF8 ||
		reservedHTTPKey([]byte(f.name)) || linkRole([]byte(f.name)) || routingKey([]byte(f.name)) || identityTarget(argumentMember([]byte(f.name))) {
		return false
	}
	b := raw
	if f.loc == LocQuery || m.container == httpForm {
		var dst [3 * maxProofBytes]byte
		var ok bool
		b, ok = singlePercentDecodeUTF8(raw, true, dst[:0])
		if !ok {
			return false
		}
	} else if m.container == httpJSON && (st.Backslashes != 0 || maskHas(&st.RawByteMask, '\\')) {
		var dst [3 * maxProofBytes]byte
		var ok bool
		b, ok = decodeJSONField(raw, dst[:0], true)
		if !ok {
			return false
		}
	}
	return len(b) <= maxProofBytes && (plainFileRecord(b) || plainCSV(b))
}

func verifiedHTTPMessageRecord(raw []byte, f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch, e *payloadRulesEngine, v *PVec2x) bool {
	st := &sc.Stats
	plainBody := f.loc == LocBody && m.container == httpOpaque && m.plainText && m.semanticValue() &&
		!m.filename && !m.fileContent && m.invalidEscapes == 0 && isFullFieldScan(raw, f, m, st)
	if len(raw) > 3*maxProofBytes || len(raw) < 24 || (f.loc != LocBody && f.loc != LocQuery) || m.literal ||
		(!plainBody && !wholeHTTPArgument(raw, f, m, st)) || st.HasFences || st.BidiMarkHits != 0 || st.NullBytes != 0 || !st.ValidUTF8 ||
		reservedHTTPKey([]byte(f.name)) || linkRole([]byte(f.name)) || routingKey([]byte(f.name)) || identityTarget(argumentMember([]byte(f.name))) {
		return false
	}
	b := raw
	if f.loc == LocQuery || m.container == httpForm {
		var dst [3 * maxProofBytes]byte
		var ok bool
		b, ok = singlePercentDecodeUTF8(raw, true, dst[:0])
		if !ok {
			return false
		}
	} else if m.container == httpJSON && (st.Backslashes != 0 || maskHas(&st.RawByteMask, '\\')) {
		var dst [3 * maxProofBytes]byte
		var ok bool
		b, ok = decodeJSONField(raw, dst[:0], true)
		if !ok {
			return false
		}
	} else if plainBody && (st.URLEncBytes != 0 || st.QueryPlusDecoded) {
		return false
	}
	if len(b) > 1024 {
		return false
	}
	kind := plainHTTPMessageKind(b)
	if kind == "" {
		return false
	}
	allowed := uint64(1 << (Dim2xSubCRLFHeaderSplit - 24))
	switch kind {
	case "redirect":
		allowed |= 1<<(Dim2xSubOpenRedirect-24) | 1<<(DimPrimSSRFNetScheme-24) | 1<<(Dim2xSubURLAuthorityRisk-24)
	case "html_response":
		allowed |= 1 << (DimPrimXSSTagDOM - 24)
	}
	if !singleFamily(v[:], allowed) || v[DimReconScannerSignal] >= minHTTPValueRisk ||
		sc.TrackUnfencedHits(ragel.TrackRaw, e.ids.reconScanner) != 0 ||
		sc.TrackUnfencedHits(ragel.TrackDecoded, e.ids.reconScanner) != 0 ||
		sc.TrackUnfencedHits(ragel.TrackRaw, e.ids.pathSensitiveFile) != 0 ||
		sc.TrackUnfencedHits(ragel.TrackDecoded, e.ids.pathSensitiveFile) != 0 {
		return false
	}
	return requestRecordProof(b).family == ""
}
