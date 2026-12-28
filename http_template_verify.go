//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

func hasSelectivePctAlnumStats(st *ragel.StreamStats) bool {
	if st == nil || st.RawDecodeFlags&ragel.DecodeFlagPercentAlnum == 0 {
		return false
	}
	const selMask0 = (uint64(1) << ' ') | (uint64(1) << '<') | (uint64(1) << '>') |
		(uint64(1) << '\'') | (uint64(1) << '"') | (uint64(1) << '(') | (uint64(1) << ')')
	const selMask1 = (uint64(1) << ('{' - 64)) | (uint64(1) << ('}' - 64))
	return st.RawByteMask[0]&selMask0 != 0 || st.RawByteMask[1]&selMask1 != 0
}

func verifiedDeclarativeTemplate(out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, f httpParamRef, m *httpFieldMeta, e *payloadRulesEngine, v *PVec2x) bool {
	rawWidth := out.Width()
	customHeader := f.loc == LocHeader && !reservedHTTPKey([]byte(f.name))
	percentCarrier := f.loc == LocQuery || (f.loc == LocBody && m.container == httpForm) ||
		((f.loc == LocCookie || customHeader) && (st.URLEncBytes > 0 || st.RawDecodeFlags&ragel.DecodeFlagPercentU != 0))
	hasNonLitRaw := st.RawDecodeFlags&ragel.DecodeFlagPercentNon25 != 0
	if (f.loc != LocBody && f.loc != LocQuery && f.loc != LocCookie && !customHeader) || m.component != httpValueOnly ||
		m.truncated || m.broken || m.conflict || m.overflow || m.identifier || m.filename || m.noTrack ||
		(percentCarrier && m.invalidEscapes != 0) || (!percentCarrier && hasNonLitRaw) ||
		isNavigationTarget(f.name) {
		return false
	}
	hexEscBad := st.HexUniEsc != 0 && (m.container != httpJSON || st.RawDecodeFlags&ragel.DecodeFlagUnsafeUnicodeEsc != 0)
	allowedEvasionHits := st.LatinFoldHits
	if m.container == httpJSON && st.HexUniEsc > 0 && !hexEscBad && !hasNonLitRaw {
		allowedEvasionHits += st.HexUniEsc
	}
	if !isFullFieldScanMeta(rawWidth, f, m, st) || st.BytesTotal < 4 || st.BytesTotal > 16384 ||
		!st.ValidUTF8 || st.NullBytes != 0 || st.B64Len != 0 ||
		st.EvasionUnicodeHits > allowedEvasionHits || st.BidiMarkHits != 0 || hexEscBad {
		return false
	}
	const allowedDecodeCtrls = uint64((1 << '\t') | (1 << '\n') | (1 << '\r'))
	encodedMakoDef := percentCarrier && st.HasDecoded && !st.NormValidUTF8 && st.NestedLayers == 2 &&
		outLexBits(out, ragel.TrackRaw)&(1<<lexPctMakoOpen) != 0
	if st.HasDecoded {
		hasNonLitDec := st.NormDecodeFlags&ragel.DecodeFlagPercentNon25 != 0
		onlyMakoDefPct := (!percentCarrier && !hasNonLitRaw) || encodedMakoDef
		if st.NormLen <= 0 || (!st.NormValidUTF8 && !onlyMakoDefPct) || st.NestedLayers > 2 ||
			(st.NestedLayers == 2 && !encodedMakoDef && (hasNonLitDec || st.RawDecodeFlags&ragel.DecodeFlagDoublePctDelim != 0)) ||
			(st.NestedLayers <= 1 && !onlyMakoDefPct && hasNonLitDec) ||
			(st.NormByteMask[0]&0xffffffff)&^allowedDecodeCtrls != 0 || st.NormByteMask[1]>>63 != 0 ||
			(percentCarrier && hasSelectivePctAlnumStats(st)) {
			return false
		}
	}

	if acts.AnyFlag(e.flags.sizedIcon) {
		return false
	}
	const allowedTemplateFamilyMask = 1<<(DimPrimTemplateExpr-24) | 1<<(Dim2xSubSSTIEngine-24) |
		1<<(DimPrimSQLDML-24) | 1<<(DimPrimSQLFunc-24) | 1<<(DimPrimTautology-24) | 1<<(Dim2xSubSQLiTimeError-24) |
		1<<(DimPrimXSSTagDOM-24) | 1<<(Dim2xSubXSSBreakout-24) | 1<<(DimPrimXXEEntity-24) |
		1<<(DimPrimPathTraversal-24)
	allowedMask := uint64(allowedTemplateFamilyMask)
	if v[Dim2xEvasionPackerObfusc] < .70 || (m.container == httpJSON && st.HexUniEsc > 0 && !hexEscBad) {
		allowedMask |= 1 << (Dim2xEvasionPackerObfusc - 24)
	}
	if m.container == httpJSON && st.Ctrls == 0 && !hasNonLitRaw && v[Dim2xSubCRLFHeaderSplit] < .70 {
		allowedMask |= 1 << (Dim2xSubCRLFHeaderSplit - 24)
	}
	if !singleFamily(v[:], allowedMask) {
		return false
	}

	id, fl := &e.ids, &e.flags
	hasArithProbe := false
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !st.HasDecoded {
			break
		}
		if acts.Slot(tr, e.slots.arithProbeScore) != 0 {
			hasArithProbe = true
		}
		if acts.Flag(tr, fl.sstiDoubleBraceGadget) ||
			acts.Flag(tr, fl.hardSSTIStandalone) ||
			acts.Flag(tr, fl.oastCanaryHost) ||
			acts.Flag(tr, fl.vbsOrDataHTML) ||
			acts.Flag(tr, fl.hardXSS) ||
			acts.Flag(tr, fl.inlineTagOnEvent) ||
			acts.Flag(tr, fl.xmlNsScriptSink) ||
			acts.Flag(tr, fl.xxeActive) ||
			acts.Flag(tr, fl.hardXXE) ||
			acts.Flag(tr, fl.hardSQLCore) ||
			acts.Flag(tr, fl.sqlSleepCall) ||
			acts.Flag(tr, fl.quotedMutation) ||
			acts.Flag(tr, fl.commandAction) ||
			acts.Flag(tr, fl.hardCmdUnix) ||
			acts.Flag(tr, fl.hardCmdWin) ||
			acts.Flag(tr, fl.sensFileAnyHit) ||
			acts.Flag(tr, fl.highRiskFile) ||
			acts.Flag(tr, fl.maskedSystemPath) {
			return false
		}
		if acts.Chain(tr, id.sqlSelectFrom).Hits != 0 ||
			acts.Chain(tr, id.sqlUnionCore).Hits != 0 ||
			acts.Chain(tr, id.sqlStackedDML).Hits != 0 ||
			(acts.Chain(tr, id.sqlQuoteTaut).Hits != 0 && (v[DimPrimSQLDML] >= .35 || acts.Flag(tr, fl.sqlCommentDash))) ||
			acts.Chain(tr, id.sqlBareTaut).Hits != 0 ||
			acts.Chain(tr, id.sqlTimeBlind).Hits != 0 ||
			acts.Chain(tr, id.sqlTimeDirect).Hits != 0 ||
			acts.Chain(tr, id.sqlErrorSys).Hits != 0 ||
			acts.Chain(tr, id.sqlOrderBy).Hits != 0 ||
			acts.Chain(tr, id.xssScriptOpen).Hits != 0 ||
			acts.Chain(tr, id.xssEventAttr).Hits != 0 ||
			acts.Chain(tr, id.xssDangerTagSink).Hits != 0 ||
			acts.Chain(tr, id.xssDOMSink).Hits != 0 ||
			acts.Chain(tr, id.xssDirectCall).Hits != 0 ||
			acts.Chain(tr, id.xssPseudoProto).Hits != 0 ||
			acts.Chain(tr, id.xxeEntitySys).Hits != 0 ||
			acts.Chain(tr, id.xxePHPFilter).Hits != 0 ||
			acts.Chain(tr, id.jndiLookup).Hits != 0 ||
			acts.Chain(tr, id.webshellExecIn).Hits != 0 ||
			acts.Chain(tr, id.webshellExecBare).Hits != 0 ||
			acts.Chain(tr, id.webshellPHP).Hits != 0 ||
			acts.Chain(tr, id.cmdShellExec).Hits != 0 ||
			acts.Chain(tr, id.cmdSubshell).Hits != 0 ||
			acts.Chain(tr, id.cmdWinPS).Hits != 0 ||
			acts.Chain(tr, id.pathSensitiveFile).Hits != 0 {
			return false
		}
	}

	vs := ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: 16384}
	switch {
	case m.container == httpJSON && rawWidth <= 16384 && !hasNonLitRaw && maskHas(&st.RawByteMask, '\\'):
		vs = ragel.ViewSpec{Kind: ragel.ViewJSON, JSONStrict: true, MaxBytes: 16384}
	case encodedMakoDef:
		if f.loc == LocQuery || m.container == httpForm {
			vs = ragel.ViewSpec{Kind: ragel.ViewPercent, Percent: viewPctFormUTF8, MaxBytes: 16384}
		} else {
			vs = ragel.ViewSpec{Kind: ragel.ViewPercent, Percent: viewPctLitUTF8, MaxBytes: 16384}
		}
	case percentCarrier && st.HasDecoded && st.URLEncBytes > 0 && st.HTMLEntCount == 0:
		vs = ragel.ViewSpec{Kind: ragel.ViewDecoded, MaxBytes: 16384}
	case st.HasDecoded && st.HTMLEntCount > 0:
		if m.container == httpOpaque && m.plainText {
			return false
		}
		if st.NestedLayers > 1 || maskHas(&st.RawByteMask, '#') || (st.NormByteMask[0]&(1<<'&') != 0 && maskHas(&st.NormByteMask, ';')) {
			return false
		}
		vs = ragel.ViewSpec{Kind: ragel.ViewDecoded, MaxBytes: 16384}
	}
	tf, ok := out.EvalDelimTemplate(vs, httpTemplateDocPlan)
	if !ok || tf.HasDisallowed {
		return false
	}
	if hasArithProbe {
		return !st.HasFences && st.HTMLEntCount == 0 && tf.HasMathLines
	}
	return tf.BalancedCurly || tf.BalancedPercent || tf.BalancedIndented
}

func hasPugExtension(b []byte) bool {
	for i := 0; i <= len(b)-4; i++ {
		if b[i] == '.' && (hasPrefixFoldBytes(b[i+1:], "pug") || hasPrefixFoldBytes(b[i+1:], "jade")) {
			return true
		}
	}
	return false
}

func hasPugExtensionCue(out ragel.RegionOutput, hasDec bool) bool {
	return outLexBits(out, ragel.TrackRaw)&(1<<lexPugExt) != 0 ||
		(hasDec && outLexBits(out, ragel.TrackDecoded)&(1<<lexPugExt) != 0)
}

