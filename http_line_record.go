//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
)

func documentRows(f ragel.RegionFacts, v ragel.ViewSpec) (projector.DocumentFacts, bool) {
	snapshot, ok := documentShapePlan.Capture(f, v)
	if !ok || snapshot.Bytes < 4 || !snapshot.Rows {
		return projector.DocumentFacts{}, false
	}
	return projector.Document(snapshot), true
}

// A data interpretation is limited to a complete, ordinary application
// field. A header, filename or actual file body cannot claim this role.
func verifiedLineRecord(out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, f httpParamRef, m *httpFieldMeta, e *payloadRulesEngine) bool {
	rawWidth := out.Width()
	if rawWidth > 3*maxProofBytes || rawWidth < 6 || (f.loc != LocBody && f.loc != LocQuery) || m.literal ||
		!wholeHTTPArgumentMeta(rawWidth, f, m, st) || st.HasFences || st.BidiMarkHits != 0 || st.NullBytes != 0 || !st.ValidUTF8 ||
		m.keyFacts.has(useReserved) || m.keyFacts.link() || m.keyFacts.has(useRoute) || identityTarget(argumentMember(unsafeStrBytes(f.name))) {
		return false
	}
	vs := ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: maxProofBytes}
	switch {
	case f.loc == LocQuery || m.container == httpForm:
		if st.RawByteMask[0]&(1<<'%'|1<<'+') != 0 || st.URLEncBytes > 0 || st.QueryPlusDecoded {
			vs = ragel.ViewSpec{Kind: ragel.ViewPercent, Percent: viewPctFormUTF8, MaxBytes: 3 * maxProofBytes}
		}
	case m.container == httpJSON && (st.Backslashes != 0 || maskHas(&st.RawByteMask, '\\')):
		vs = ragel.ViewSpec{Kind: ragel.ViewJSON, JSONStrict: true, MaxBytes: 3 * maxProofBytes}
	}
	lf, ok := documentRows(out.Facts(), vs)
	return ok && !lf.HasForbidden && (lf.PlainCSV || lf.PlainKVRecord || (lf.PlainHeaderBody && lf.HeaderLineCount <= 2))
}

func verifiedHTTPMessageRecord(out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, f httpParamRef, m *httpFieldMeta, e *payloadRulesEngine, v *PVec2x) bool {
	rawWidth := out.Width()
	plainBody := f.loc == LocBody && m.container == httpOpaque && m.plainText && m.semanticValue() &&
		!m.filename && !m.fileContent && m.invalidEscapes == 0 && isFullFieldScanMeta(rawWidth, f, m, st)
	if rawWidth > 3*maxProofBytes || rawWidth < 24 || (f.loc != LocBody && f.loc != LocQuery) || m.literal ||
		(!plainBody && !wholeHTTPArgumentMeta(rawWidth, f, m, st)) || st.HasFences || st.BidiMarkHits != 0 || st.NullBytes != 0 || !st.ValidUTF8 ||
		m.keyFacts.has(useReserved) || m.keyFacts.link() || m.keyFacts.has(useRoute) || identityTarget(argumentMember(unsafeStrBytes(f.name))) {
		return false
	}
	vs := ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: 1024}
	switch {
	case f.loc == LocQuery || m.container == httpForm:
		if st.RawByteMask[0]&(1<<'%'|1<<'+') != 0 || st.URLEncBytes > 0 || st.QueryPlusDecoded {
			vs = ragel.ViewSpec{Kind: ragel.ViewPercent, Percent: viewPctFormUTF8, MaxBytes: 3 * maxProofBytes}
		}
	case m.container == httpJSON && (st.Backslashes != 0 || maskHas(&st.RawByteMask, '\\')):
		vs = ragel.ViewSpec{Kind: ragel.ViewJSON, JSONStrict: true, MaxBytes: 3 * maxProofBytes}
	default:
		if plainBody && (st.URLEncBytes != 0 || st.QueryPlusDecoded) {
			return false
		}
	}
	lf, ok := documentRows(out.Facts(), vs)
	if !ok || lf.PlainHTTPKind == 0 {
		return false
	}
	allowed := uint64(1 << (Dim2xSubCRLFHeaderSplit - 24))
	switch lf.PlainHTTPKind {
	case 2: // "redirect"
		allowed |= 1<<(Dim2xSubOpenRedirect-24) | 1<<(DimPrimSSRFNetScheme-24) | 1<<(Dim2xSubURLAuthorityRisk-24)
	case 3: // "html_response"
		allowed |= 1 << (DimPrimXSSTagDOM - 24)
	}
	return singleFamily(v[:], allowed) && v[DimReconScannerSignal] < minHTTPValueRisk &&
		acts.Chain(ragel.TrackRaw, e.ids.reconScanner).Unfenced == 0 &&
		acts.Chain(ragel.TrackDecoded, e.ids.reconScanner).Unfenced == 0 &&
		acts.Chain(ragel.TrackRaw, e.ids.pathSensitiveFile).Unfenced == 0 &&
		acts.Chain(ragel.TrackDecoded, e.ids.pathSensitiveFile).Unfenced == 0
}
