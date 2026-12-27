//go:build minirehs_regions

package secvec

import (
	"bytes"

	"github.com/yaklang/minirehs/ragel"
)

var ormEncodedBreaksTerms = compileTerms("%0d", "%0a")

// Verify the original and decoded views before passing a single complete
// statement to the shared token verifier. Preserve cross-family evidence.
func (views *fieldProjections) verifiedORMQuery(raw []byte, f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch, e *payloadRulesEngine, v *PVec2x) bool {
	st := &sc.Stats
	customHeader := f.loc == LocHeader && !reservedHTTPKey([]byte(f.name))
	percentCarrier := f.loc == LocQuery || (f.loc == LocBody && m.container == httpForm) ||
		((f.loc == LocCookie || customHeader) && (st.URLEncBytes > 0 || hasUnicodePercentU(raw)))
	if (f.loc != LocBody && f.loc != LocQuery && f.loc != LocCookie && !customHeader) || m.component != httpValueOnly ||
		m.truncated || m.broken || m.conflict || m.overflow || m.identifier || m.filename || m.noTrack ||
		(percentCarrier && m.invalidEscapes != 0) || (!percentCarrier && hasPercentHexEscape(raw)) ||
		isNavigationTarget(f.name) {
		return false
	}
	hexEscBad := st.HexUniEsc != 0 && (m.container != httpJSON || hasUnsafeJSONUnicodeEscape(raw))
	if !isFullFieldScan(raw, f, m, st) || st.BytesTotal < 12 || st.BytesTotal > 16384 ||
		!st.ValidUTF8 || st.NullBytes != 0 || st.B64Len != 0 ||
		st.EvasionUnicodeHits != 0 || st.BidiMarkHits != 0 || hexEscBad {
		return false
	}
	const allowedDecodeCtrls = uint64((1 << '\t') | (1 << '\n') | (1 << '\r'))
	if st.HasDecoded {
		maxLayers := 1
		if st.HTMLEntCount > 0 && percentCarrier {
			maxLayers = 2
		}
		if st.NormLen <= 0 || !st.NormValidUTF8 || st.NestedLayers > maxLayers ||
			(st.NormByteMask[0]&0xffffffff)&^allowedDecodeCtrls != 0 || st.NormByteMask[1]>>63 != 0 ||
			(percentCarrier && hasSelectivePercentAlnum(raw)) || hasPercentHexEscape(sc.NormBytes()) {
			return false
		}
	}

	// Cross-domain primitive isolation: allow SQL dims, plus CmdShellMeta/CMDiUnix ONLY for
	// MySQL backtick-quoted identifiers, PathTraversal ONLY for sqlmock '\..' regex assertions,
	// and Template/Markup dims ONLY for MyBatis #{param} / XML SQL mapper definitions.
	view := raw
	if m.container == httpJSON && st.URLEncBytes == 0 && maskHas(&st.RawByteMask, '\\') {
		var ok bool
		view, ok = views.json(raw, nil, true)
		if !ok || hasPercentHexEscape(view) {
			return false
		}
	} else if st.HasDecoded && (st.HTMLEntCount == 0 || st.URLEncBytes > 0) {
		view = sc.NormBytes()
	}

	isPing := isConstantHSQLDBPingSQL(view)
	hasMyBatis := isPing || bytes.Contains(view, []byte("#{")) || bytes.Contains(view, []byte("<include")) ||
		fastSeekLowerNeedle(view, "<selectkey") >= 0 ||
		(bytes.Contains(view, []byte("#if(")) && bytes.Contains(view, []byte("@{")))
	allowedORMFamilyMask := uint64(1<<(DimPrimSQLDML-24) | 1<<(DimPrimSQLFunc-24) |
		1<<(DimPrimTautology-24) | 1<<(Dim2xSubSQLiTimeError-24) | 1<<(Dim2xSubSQLiUnionStack-24) |
		1<<(DimPrimCmdShellMeta-24) | 1<<(Dim2xSubCMDiUnix-24) | 1<<(DimPrimPathTraversal-24))
	if m.container == httpJSON && st.HexUniEsc > 0 && !hexEscBad {
		allowedORMFamilyMask |= 1 << (Dim2xEvasionPackerObfusc - 24)
	}
	if hasMyBatis {
		allowedORMFamilyMask |= 1<<(DimPrimTemplateExpr-24) | 1<<(Dim2xSubSSTIEngine-24) |
			1<<(DimPrimXSSTagDOM-24) | 1<<(Dim2xSubXSSBreakout-24)
		if st.HTMLEntCount > 0 {
			allowedORMFamilyMask |= 1 << (Dim2xEvasionPackerObfusc - 24)
			if bytes.IndexByte(raw, '\r') < 0 && bytes.IndexByte(raw, '\n') < 0 && !ormEncodedBreaksTerms.ContainsAny(raw) {
				allowedORMFamilyMask |= 1 << (Dim2xSubCRLFHeaderSplit - 24)
			}
		}
	}
	if !singleFamily(v[:], allowedORMFamilyMask) {
		return false
	}

	id, fl := &e.ids, &e.flags
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !st.HasDecoded {
			break
		}
		if sc.TrackSlot(tr, e.slots.arithProbeScore) != 0 ||
			sc.TrackHasFlag(tr, fl.hardSQLUnionNull) ||
			sc.TrackHasFlag(tr, fl.doubleDash) ||
			sc.TrackHasFlag(tr, fl.sqlSleepCall) ||
			sc.TrackHasFlag(tr, fl.hardXSS) ||
			sc.TrackHasFlag(tr, fl.inlineTagOnEvent) ||
			sc.TrackHasFlag(tr, fl.xmlNsScriptSink) ||
			sc.TrackHasFlag(tr, fl.sstiDoubleBraceGadget) ||
			sc.TrackHasFlag(tr, fl.hardSSTIStandalone) ||
			sc.TrackHasFlag(tr, fl.xxeActive) ||
			sc.TrackHasFlag(tr, fl.hardXXE) ||
			sc.TrackHasFlag(tr, fl.hardCmdUnix) ||
			sc.TrackHasFlag(tr, fl.hardCmdWin) ||
			sc.TrackHasFlag(tr, fl.sensFileAnyHit) ||
			sc.TrackHasFlag(tr, fl.highRiskFile) ||
			sc.TrackHasFlag(tr, fl.maskedSystemPath) ||
			sc.TrackHasFlag(tr, fl.oastCanaryHost) {
			return false
		}
		if sc.TrackChainHits(tr, id.sqlTimeBlind) != 0 ||
			sc.TrackChainHits(tr, id.sqlTimeDirect) != 0 ||
			sc.TrackChainHits(tr, id.sqlQuoteTaut) != 0 ||
			sc.TrackChainHits(tr, id.xssScriptOpen) != 0 ||
			sc.TrackChainHits(tr, id.xssEventAttr) != 0 ||
			sc.TrackChainHits(tr, id.xssDangerTagSink) != 0 ||
			sc.TrackChainHits(tr, id.xssDOMSink) != 0 ||
			sc.TrackChainHits(tr, id.xssDirectCall) != 0 ||
			sc.TrackChainHits(tr, id.xssPseudoProto) != 0 ||
			sc.TrackChainHits(tr, id.jndiLookup) != 0 ||
			sc.TrackChainHits(tr, id.xxeEntitySys) != 0 ||
			sc.TrackChainHits(tr, id.xxePHPFilter) != 0 ||
			sc.TrackChainHits(tr, id.webshellExecIn) != 0 ||
			sc.TrackChainHits(tr, id.webshellExecBare) != 0 ||
			sc.TrackChainHits(tr, id.cmdShellExec) != 0 ||
			sc.TrackChainHits(tr, id.cmdWinPS) != 0 ||
			sc.TrackChainHits(tr, id.pathDotDotMulti) != 0 ||
			sc.TrackChainHits(tr, id.pathSensitiveFile) != 0 {
			return false
		}
	}

	if (v[DimPrimCmdShellMeta] >= minHTTPValueRisk || v[Dim2xSubCMDiUnix] >= minHTTPValueRisk) &&
		!bytes.Contains(view, []byte("`")) {
		return false
	}
	if v[DimPrimPathTraversal] >= minHTTPValueRisk && !bytes.Contains(view, []byte(`\..`)) {
		return false
	}
	if bytes.Contains(view, []byte("; --")) || bytes.Contains(view, []byte(";--")) {
		return false
	}
	// Canonicalization may have consumed a comment between tokens.
	// Require the existing explicit ORM witness on that track.
	allowRecord := st.CommentHits == 0
	if allowRecord && f.loc != LocQuery && f.loc != LocBody && hasPrefixFoldBytes(trimASCIISpaceBytes(view), "insert") {
		allowRecord = false
	}
	return isVerifiedORMQueryBytesOpts(view, allowRecord)
}

func (views *fieldProjections) isVerifiedORMQueryView(data []byte, isJSON bool) bool {
	if isJSON && bytes.IndexByte(data, '\\') >= 0 {
		var jsonBuf [4096]byte
		unesc, ok := views.json(data, jsonBuf[:0], true)
		if ok {
			return isVerifiedORMQueryBytesOpts(unesc, false)
		}
	}
	return isVerifiedORMQueryBytesOpts(data, false)
}
