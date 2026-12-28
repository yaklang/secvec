//go:build minirehs_regions

package secvec

import (
	"bytes"

	"github.com/yaklang/minirehs/ragel"
)

var ormEncodedBreaksTerms = compileTerms("%0d", "%0a")

// Verify the original and decoded views before passing a single complete
// statement to the shared token verifier. Preserve cross-family evidence.
func verifiedORMQuery(out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, f httpParamRef, m *httpFieldMeta, e *payloadRulesEngine, v *PVec2x) bool {
	rawWidth := out.Width()
	customHeader := f.loc == LocHeader && !reservedHTTPKey([]byte(f.name))
	percentCarrier := f.loc == LocQuery || (f.loc == LocBody && m.container == httpForm) ||
		((f.loc == LocCookie || customHeader) && (st.URLEncBytes > 0 || st.RawDecodeFlags&ragel.DecodeFlagPercentU != 0))
	if (f.loc != LocBody && f.loc != LocQuery && f.loc != LocCookie && !customHeader) || m.component != httpValueOnly ||
		m.truncated || m.broken || m.conflict || m.overflow || m.identifier || m.filename || m.noTrack ||
		(percentCarrier && m.invalidEscapes != 0) || (!percentCarrier && st.RawDecodeFlags&ragel.DecodeFlagPercentHex != 0) ||
		isNavigationTarget(f.name) {
		return false
	}
	hexEscBad := st.HexUniEsc != 0 && (m.container != httpJSON || st.RawDecodeFlags&ragel.DecodeFlagUnsafeUnicodeEsc != 0)
	if !isFullFieldScanMeta(rawWidth, f, m, st) || st.BytesTotal < 12 || st.BytesTotal > 16384 ||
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
			(percentCarrier && hasSelectivePctAlnumStats(st)) || st.NormDecodeFlags&ragel.DecodeFlagPercentHex != 0 {
			return false
		}
	}

	jsonView := m.container == httpJSON && st.URLEncBytes == 0 && maskHas(&st.RawByteMask, '\\')
	decView := !jsonView && st.HasDecoded && (st.HTMLEntCount == 0 || st.URLEncBytes > 0)
	vs := ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: 16384}
	trLex := ragel.TrackRaw
	if jsonView {
		vs = ragel.ViewSpec{Kind: ragel.ViewJSON, JSONStrict: true, MaxBytes: 16384}
	} else if decView {
		vs = ragel.ViewSpec{Kind: ragel.ViewDecoded, MaxBytes: 16384}
		trLex = ragel.TrackDecoded
	}
	sf, ok := out.EvalSQLStmtTokens(vs, httpSQLDocPlan)
	if !ok || !sf.ValidSingleStmt || sf.HasSemicolon || sf.HasComment || sf.HasConstComp || sf.DisallowedHit {
		return false
	}
	lex := outLexBits(out, trLex)
	hasMyBatis := lex&(1<<lexMyBatisDirect) != 0 || (lex&(1<<lexMyBatisIf) != 0 && lex&(1<<lexMyBatisAt) != 0)
	if jsonView && !hasMyBatis {
		if mBits, mOK := out.MatchViewMask(vs, fieldLexMask); mOK {
			hasMyBatis = mBits[0]&(1<<lexMyBatisDirect) != 0 || (mBits[0]&(1<<lexMyBatisIf) != 0 && mBits[0]&(1<<lexMyBatisAt) != 0)
		}
	}
	filteredRead := !sf.HasAs && sf.HasFrom && !sf.HasOr && !sf.HasUnion && sf.SubquerySelects == 0 && sf.QuotedIdents == 0 &&
		(sf.HasWhere || sf.HasOrderBy) && (!sf.HasWildcard || sf.HasWhere)
	hasORMWitness := sf.HasPlaceholder || sf.HasConstantPing || hasMyBatis || filteredRead ||
		sf.QuotedIdents >= 2 ||
		(sf.QuotedIdents >= 1 && sf.QualDots >= 1) ||
		(sf.SubquerySelects >= 1 && sf.QualDots >= 2) ||
		(sf.HasGroupBy && sf.HasOrderBy && sf.HasAs) ||
		(sf.QualDots >= 4 && sf.HasAs && sf.HasWhere && sf.HasOrderBy) ||
		(sf.EscapedPunct >= 1 && (sf.QuotedIdents >= 1 || sf.EscapedPunct >= 2)) ||
		(sf.HasJoin && sf.HasJoinCond && sf.QualDots >= 1) ||
		(sf.HasValues && (sf.HasAs || sf.QuotedIdents >= 1))
	if !hasORMWitness {
		return false
	}
	hasBacktick := maskHas(&st.RawByteMask, '`') || (decView && maskHas(&st.NormByteMask, '`'))
	hasBslashDotDot := lex&(1<<lexBslashDotDot) != 0

	allowedORMFamilyMask := uint64(1<<(DimPrimSQLDML-24) | 1<<(DimPrimSQLFunc-24) |
		1<<(DimPrimTautology-24) | 1<<(Dim2xSubSQLiTimeError-24) | 1<<(Dim2xSubSQLiUnionStack-24) |
		1<<(DimPrimCmdShellMeta-24) | 1<<(Dim2xSubCMDiUnix-24) | 1<<(DimPrimPathTraversal-24))
	if m.container == httpJSON && st.HexUniEsc > 0 && !hexEscBad {
		allowedORMFamilyMask |= 1 << (Dim2xEvasionPackerObfusc - 24)
	}
	if hasMyBatis || sf.HasConstantPing {
		allowedORMFamilyMask |= 1<<(DimPrimTemplateExpr-24) | 1<<(Dim2xSubSSTIEngine-24) |
			1<<(DimPrimXSSTagDOM-24) | 1<<(Dim2xSubXSSBreakout-24)
		if st.HTMLEntCount > 0 {
			allowedORMFamilyMask |= 1 << (Dim2xEvasionPackerObfusc - 24)
			if st.RawByteMask[0]&(1<<'\r'|1<<'\n') == 0 && outLexBits(out, ragel.TrackRaw)&(1<<lexPctCRLF) == 0 {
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
		if acts.Slot(tr, e.slots.arithProbeScore) != 0 ||
			acts.Flag(tr, fl.hardSQLUnionNull) ||
			acts.Flag(tr, fl.doubleDash) ||
			acts.Flag(tr, fl.sqlSleepCall) ||
			acts.Flag(tr, fl.hardXSS) ||
			acts.Flag(tr, fl.inlineTagOnEvent) ||
			acts.Flag(tr, fl.xmlNsScriptSink) ||
			acts.Flag(tr, fl.sstiDoubleBraceGadget) ||
			acts.Flag(tr, fl.hardSSTIStandalone) ||
			acts.Flag(tr, fl.xxeActive) ||
			acts.Flag(tr, fl.hardXXE) ||
			acts.Flag(tr, fl.hardCmdUnix) ||
			acts.Flag(tr, fl.hardCmdWin) ||
			acts.Flag(tr, fl.sensFileAnyHit) ||
			acts.Flag(tr, fl.highRiskFile) ||
			acts.Flag(tr, fl.maskedSystemPath) ||
			acts.Flag(tr, fl.oastCanaryHost) {
			return false
		}
		if acts.Chain(tr, id.sqlTimeBlind).Hits != 0 ||
			acts.Chain(tr, id.sqlTimeDirect).Hits != 0 ||
			acts.Chain(tr, id.sqlQuoteTaut).Hits != 0 ||
			acts.Chain(tr, id.xssScriptOpen).Hits != 0 ||
			acts.Chain(tr, id.xssEventAttr).Hits != 0 ||
			acts.Chain(tr, id.xssDangerTagSink).Hits != 0 ||
			acts.Chain(tr, id.xssDOMSink).Hits != 0 ||
			acts.Chain(tr, id.xssDirectCall).Hits != 0 ||
			acts.Chain(tr, id.xssPseudoProto).Hits != 0 ||
			acts.Chain(tr, id.jndiLookup).Hits != 0 ||
			acts.Chain(tr, id.xxeEntitySys).Hits != 0 ||
			acts.Chain(tr, id.xxePHPFilter).Hits != 0 ||
			acts.Chain(tr, id.webshellExecIn).Hits != 0 ||
			acts.Chain(tr, id.webshellExecBare).Hits != 0 ||
			acts.Chain(tr, id.cmdShellExec).Hits != 0 ||
			acts.Chain(tr, id.cmdWinPS).Hits != 0 ||
			acts.Chain(tr, id.pathDotDotMulti).Hits != 0 ||
			acts.Chain(tr, id.pathSensitiveFile).Hits != 0 {
			return false
		}
	}

	if (v[DimPrimCmdShellMeta] >= minHTTPValueRisk || v[Dim2xSubCMDiUnix] >= minHTTPValueRisk) && !hasBacktick {
		return false
	}
	if v[DimPrimPathTraversal] >= minHTTPValueRisk && !hasBslashDotDot {
		return false
	}
	return true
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
