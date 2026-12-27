package secvec

import (
	"math"
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
)

// These can initiate a primitive or a document interpretation even when
// no chain progressed. Include all alternatives of the trailing command
// recognizer. The active track of a decoded segment can differ from raw.
func primitiveFlagMask(f *payloadFlagIDs) [ragel.FlagWords]uint64 {
	return ragel.BuildFlagMask(
		f.numericPredicate, f.numericOrdinals, f.scalarSubquery, f.sqlFragment, f.templateRuntime, f.sliceProgram, f.nativeWord, f.nativeBinding,
		f.openAPIRef, f.systemdUnit, f.xmlNsScriptSink, f.inlineTagOnEvent,
		f.schemeRelJS, f.urlAuthCue, f.openRedirHint, f.hasEncNewline, f.headerTransition, f.morphTrailingDotJWT,
		f.midSlashDotDot, f.trailingDotDot,
		f.trailingBareShellCmd, f.trailingBareShellSuf, f.trailingNewlineShellSuf,
		f.exactBareIDCmd, f.trailingAmpID, f.trailingEscShellSuf, f.winNetstatLit,
	)
}

// corroboratedFlagMask identifies non-chain syntax or magic witnesses that
// corroborate an HTTP scalar primitive even when no attack chain completed.
func corroboratedFlagMask(f *payloadFlagIDs) [ragel.FlagWords]uint64 {
	return ragel.BuildFlagMask(
		f.numericPredicate, f.numericOrdinals, f.scalarSubquery, f.sqlFragment, f.templateRuntime, f.sliceProgram, f.nativeWord, f.nativeBinding,
		f.xmlNsScriptSink, f.inlineTagOnEvent, f.hardXSS, f.vbsOrDataHTML,
		f.schemeRelJS, f.hasEncNewline, f.crlfSynthHeader, f.headerTransition, f.morphTrailingDotJWT,
		f.midSlashDotDot, f.trailingDotDot, f.dotDotSlash, f.hasDotDotSlash, f.tripleDotDot,
		f.maskedSystemPath, f.highRiskFile, f.sensFileAnyHit, f.encDotOrFileScheme,
		f.highRiskSSRF, f.internalSSRFHost, f.oastCanaryHost, f.uriSchemeGopher, f.nonFileDangerScheme,
		f.trailingBareShellCmd, f.trailingBareShellSuf, f.trailingNewlineShellSuf,
		f.exactBareIDCmd, f.trailingAmpID, f.trailingEscShellSuf, f.winNetstatLit,
		f.hardCmdUnix, f.hardCmdWin, f.hardUnixShellTok, f.boundListing, f.computedOutput, f.pathDelay, f.shellDelay, f.pipeCommand,
		f.hardSQLUnionNull, f.hardSQLCore, f.hardSQLConfirm, f.quotedMutation, f.sqlSleepCall, f.numericSleepCall,
		f.sqlDDLOrWaitfor, f.sqlSemiUpdateTick, f.quotedComparison, f.boundComparison, f.pathProjection, f.pathPredicate,
		f.javaSerMagic, f.ro0abLit, f.hardJavaSorted, f.hardFastjsonType, f.hardFastjsonPkg, f.escapedFastjsonType, f.hardDeserPHPPy,
		f.xxeActive, f.hardXXE, f.phpOpenTag, f.erbOpenTag, f.sstiDoubleBraceGadget, f.htmlEscJNDILit, f.nosqlActivePunct,
	)
}

func (eng *payloadRulesEngine) independentPrimitive(ws *embedWorkspace, v *PVec2x, arithmetic float32, magic, decoded bool) bool {
	return arithmetic != 0 || magic || ws.cv.hexUniEsc >= 5 || ws.cv.htmlEntCount >= 6 || v[DimBinaryCtrlRatio] >= 0.45 ||
		ws.sc.TrackHasAnyFlag(ragel.TrackRaw, &eng.primitiveFlags) || decoded && ws.sc.TrackHasAnyFlag(ragel.TrackDecoded, &eng.primitiveFlags)
}

// The later document projections also use pre-disambiguation values.
// Retain them separately from the public vector.
type primitiveFacts struct {
	unionScore, stackDML, jndiScore           float32
	dJava, dPHPPy, wsExecIn, packerScore      float32
	redirScore, jwtTamper, crlfScore, obfSSRF float32
	explicitSQL, cleanSystemd, openAPIRef     bool
}

func (eng *payloadRulesEngine) projectPrimitives(
	v2 *PVec2x, ws *embedWorkspace, outSum *segmentSummary,
	profile SensitivityProfile, chainScores *[64]float32,
	bg *[ragel.MaxCategories][ragel.MaxCategories]uint16,
	morphSrc, normView []byte, activeText uint64, activeTr ragel.TrackKind, arithProbe float32,
	flagJavaSerMagic, isCleanMinJS, isCleanSrcCode bool,
) primitiveFacts {
	st, flags, ids := &ws.sc.Stats, &eng.flags, &eng.ids
	getChain := func(id ragel.ChainID) float32 { return chainScores[id] }
	rawOnly := activeTr == ragel.TrackRaw
	decViewActive := !rawOnly
	quotesSingle, quotesDouble, quotesTick := st.QuotesSingle, st.QuotesDouble, st.QuotesTick
	totalQuotes := quotesSingle + quotesDouble + quotesTick
	backslashes, slashes, spaces, highBytes, symbols := st.Backslashes, st.Slashes, st.Spaces, st.HighBytes, st.Symbols
	validUTF8 := highBytes == 0 || st.ValidUTF8
	fn := float64(len(morphSrc))
	// The finished tracks are read-only. Query flags after their chain
	// and profile guards so unrelated rules need no lookups.
	has := func(f ragel.FlagID) bool { return hasRawOrDecFlag(ws.sc, decViewActive, f) }
	flagDoubleDash := has(flags.doubleDash)
	flagURLAuthCue := has(flags.urlAuthCue)
	var noProseExploitSyms bool
	if rawOnly {
		noProseExploitSyms = totalQuotes == 0 && backslashes == 0 &&
			st.Freq[';'] == 0 && st.Freq['|'] == 0 && st.Freq['$'] == 0 &&
			st.Freq['<'] == 0 && st.Freq['>'] == 0 && st.Freq['{'] == 0 && st.Freq['}'] == 0 &&
			!flagDoubleDash
	} else {
		noProseExploitSyms = !st.HasAnyActiveByte(true, &maskProseExploitSyms) && !flagDoubleDash
	}
	proseLike := validUTF8 && noProseExploitSyms &&
		((highBytes >= 9 && float64(symbols)/fn < 0.12) || (spaces >= 3 && float64(symbols)/fn < 0.08 && outSum.proseSignal >= 0.33))
	cleanURIOrMail := false
	if !rawOnly || (quotesSingle == 0 && quotesDouble == 0 &&
		st.Freq[' '] == 0 && st.Freq['\t'] == 0 && st.Freq['\r'] == 0 && st.Freq['\n'] == 0 &&
		st.Freq['('] == 0 && st.Freq[')'] == 0 && st.Freq[';'] == 0 && st.Freq['*'] == 0 && st.Freq[','] == 0 &&
		(st.Freq['@'] > 0 || st.Freq[':'] > 0)) {
		cleanURIOrMail = !st.HasAnyActiveByte(!rawOnly, &maskCleanURIInvalid) && !flagDoubleDash &&
			(cleanEmailOrTimestamp(st, !rawOnly, activeText) || activeText&morphologySchemeHTTP != 0)
	}

	// Bigram 2nd-order operator transition bonuses
	sqlBigram := float64(bg[CatQuoteDelim][CatLogicComp]+bg[CatLogicComp][CatSQLVerb]+
		bg[CatQuoteDelim][CatSQLVerb]+bg[CatSQLVerb][CatSQLVerb]+
		bg[CatSQLVerb][CatSQLFuncSys]+bg[CatEncodeComment][CatSQLVerb]) * 0.08
	xssBigram := float64(bg[CatMarkupTag][CatEventProto]+bg[CatEventProto][CatJSCodeStruct]+
		bg[CatMarkupTag][CatJSCodeStruct]+bg[CatQuoteDelim][CatMarkupTag]) * 0.08
	cmdBigram := float64(bg[CatShellMetaBin][CatShellMetaBin]+bg[CatQuoteDelim][CatShellMetaBin]) * 0.08

	// Match the weight of a single complete chain in trackChainScore.
	const oneSQLMatch = 0.80 + 0.12
	// 24: prim_sql_dml & 64: sub_sqli_union_stack
	unionScore := maxF32(getChain(ids.sqlUnionCore), getChain(ids.sqlUnionFrom))
	selFrom := getChain(ids.sqlSelectFrom)
	stackDML := getChain(ids.sqlStackedDML)
	mutDML := getChain(ids.sqlMutateTarget)
	orderByProbe := getChain(ids.sqlOrderBy)
	subquery := has(flags.scalarSubquery)
	if subquery || has(flags.sqlFragment) {
		selFrom = maxF32(selFrom, oneSQLMatch)
	}
	if has(flags.numericOrdinals) {
		orderByProbe = maxF32(orderByProbe, oneSQLMatch)
	}
	sqlDML := clamp01(math.Max(math.Max(float64(maxF32(unionScore, stackDML)), float64(maxF32(selFrom, mutDML))), float64(orderByProbe)*0.92) + sqlBigram)
	// Spaces separating clauses in a complete expression are not prose.
	explicitSQL := subquery || selFrom >= 0.85 && has(flags.selectStarFrom) && trackTrimStats(st, !rawOnly).LastByte == ';'
	if !explicitSQL && (proseLike || cleanURIOrMail || (outSum.docArticleSignal >= 0.50 && selFrom < 0.70 && mutDML < 0.70)) && unionScore < 0.70 && stackDML < 0.70 && orderByProbe < 0.70 {
		sqlDML *= 0.14
	}
	v2[DimPrimSQLDML] = sqlDML
	v2[Dim2xSubSQLiUnionStack] = maxF32(unionScore, stackDML)

	// 25: prim_sql_func & 65: sub_sqli_time_error
	timeScore := maxF32(getChain(ids.sqlTimeBlind), getChain(ids.sqlTimeDirect))
	// Exclude Go/Python/Java method calls like time.Sleep(...) or Thread.sleep(...)
	if timeScore > 0 && getChain(ids.sqlTimeBlind) == 0 && has(flags.dotSleep) && !has(flags.sqlSleepCall) {
		timeScore = 0
	}
	errSysScore := getChain(ids.sqlErrorSys)
	v2[DimPrimSQLFunc] = maxF32(timeScore, errSysScore)
	// Orthogonalize dim[65] (time-blind + ORDER BY probe SQLi) from dim[25] (combined time + error/metadata SQLi)
	// to eliminate the r=0.999 collinearity discovered in the 88d feature audit while keeping 64d prefix intact.
	v2[Dim2xSubSQLiTimeError] = maxF32(timeScore, orderByProbe)

	// 26: prim_tautology
	tautRaw := maxF32(getChain(ids.sqlQuoteTaut), getChain(ids.sqlBareTaut))
	if tautRaw > 0 && getChain(ids.sqlQuoteTaut) == 0 && (has(flags.jsEqOrOps) || numericDisplay(ws.sc, flags)) {
		tautRaw = 0
	}
	if has(flags.numericPredicate) {
		tautRaw = maxF32(tautRaw, oneSQLMatch)
	}
	v2[DimPrimTautology] = clamp01(float64(tautRaw) + sqlBigram*0.5)

	// 27: prim_xss_tag_dom, 28: prim_xss_event_proto, 66: sub_xss_breakout, 67: sub_xss_dom_sink
	xssTag := maxF32(getChain(ids.xssBreakoutTag), maxF32(getChain(ids.xssDangerTagSink), getChain(ids.xssScriptOpen)))
	xssDirect := getChain(ids.xssDirectCall)
	if xssDirect > 0 && xssTag == 0 && getChain(ids.xssEventAttr) == 0 && (isCleanMinJS || isCleanSrcCode || outSum.docArticleSignal >= 0.50) {
		xssDirect *= 0.15
	}
	xssDom := maxF32(getChain(ids.xssDOMSink), xssDirect)
	xssPseudo := getChain(ids.xssPseudoProto)
	if xssPseudo > 0 && xssTag == 0 && xssDom == 0 && getChain(ids.xssEventAttr) == 0 &&
		spaces >= 3 && has(flags.jsColonSpace) && !has(flags.vbsOrDataHTML) {
		if rawOnly {
			if totalQuotes == 0 && backslashes == 0 &&
				st.Freq['(']+st.Freq[')']+st.Freq['<']+st.Freq['>']+st.Freq['=']+st.Freq[';']+st.Freq['%']+st.Freq['{']+st.Freq['}'] == 0 {
				xssPseudo = 0
			}
		} else if !st.HasAnyActiveByte(true, &maskXSSPseudoInvalid) {
			xssPseudo = 0
		}
	}
	xssEv := maxF32(getChain(ids.xssEventAttr), xssPseudo)
	if xssEv < 0.88 && !isCleanMinJS && !isCleanSrcCode && outSum.docArticleSignal < 0.50 && (!rawOnly || st.Freq['<'] > 0) {
		evTr := ragel.TrackRaw
		if !rawOnly {
			evTr = ragel.TrackDecoded
		}
		var inlineEv float32
		if ws.sc.TrackHasFlag(evTr, flags.xmlNsScriptSink) {
			inlineEv = 0.90
		} else if ws.sc.TrackHasFlag(evTr, flags.inlineTagOnEvent) {
			inlineEv = 0.88
		}
		if inlineEv > xssEv {
			xssEv = inlineEv
			if xssTag < 0.72 {
				xssTag = 0.72
			}
		}
	}
	schemeRelJSTarget := ws.sc.TrackHasFlag(activeTr, flags.schemeRelJS)
	if schemeRelJSTarget {
		xssTag = 0
		xssDom = 0
		xssEv = 0
	}
	v2[DimPrimXSSTagDOM] = clamp01(float64(maxF32(xssTag, xssDom)) + xssBigram)
	v2[DimPrimXSSEventProto] = clamp01(float64(xssEv) + xssBigram*0.5)

	// CRLF response/request splitting
	ssrfRaw := maxF32(getChain(ids.ssrfInternal), getChain(ids.ssrfDangerScheme))
	var obfSSRF, obfPublicRedir float32
	if flagURLAuthCue {
		obfSSRF = float32(ws.sc.TrackReg(activeTr, eng.regs.obfSSRFRisk)) * 0.01
		obfPublicRedir = float32(ws.sc.TrackReg(activeTr, eng.regs.obfRedirRisk)) * 0.01
	}
	var crlfScore float32
	if (ws.cv.urlEncBytes >= 3 || ws.cv.evasionUnicodeHits > 0) && has(flags.hasEncNewline) && ws.sc.TrackHasFlag(ragel.TrackDecoded, flags.crlfSynthHeader) {
		crlfScore = maxF32(getChain(ids.crlfSplit), 0.90)
	} else {
		crlfScore = getChain(ids.crlfSplit)
	}
	if has(flags.headerTransition) {
		crlfScore = maxF32(crlfScore, 0.90)
	}
	if crlfScore < 0.75 || ssrfRaw >= 0.85 || isWellFormedMultipartPayloadBlock(morphSrc) {
		crlfScore = 0
	}
	var redirScore float32
	var bareRedir, ctxRedir float32
	if flagURLAuthCue {
		bareRedir = float32(ws.sc.TrackReg(activeTr, eng.regs.bareOpenRedirScore)) * 0.01
	}
	if has(flags.openRedirHint) && !has(flags.internalSSRFHost) && !has(flags.xmlEntityOrDoc) {
		ctxRedir = evalOpenRedirFromScratch(ws.sc, activeTr, has(flags.oastCanaryHost), eng)
	}
	redirCand := maxF32(maxF32(getChain(ids.openRedirect), maxF32(bareRedir, ctxRedir)), obfPublicRedir)
	if schemeRelJSTarget && redirCand < 0.92 {
		redirCand = 0.92
	}
	openRedirOverridesOAST := redirCand >= 0.85 && obfSSRF < 0.70 && getChain(ids.ssrfDangerScheme) == 0 && !has(flags.internalSSRFHost)
	if crlfScore < 0.70 && obfSSRF < 0.70 && xssTag < 0.70 && xssDom < 0.70 && (ssrfRaw < 0.70 || openRedirOverridesOAST) {
		redirScore = redirCand
	}
	jwtTamper := getChain(ids.authJWTTamper)
	if (st.Freq['.'] >= 2 && isUnsignedTrailingDotJWTTrack(ws.sc, ragel.TrackRaw, eng)) ||
		(!rawOnly && isUnsignedTrailingDotJWTTrack(ws.sc, ragel.TrackDecoded, eng)) {
		jwtTamper = 0.94
	}
	v2[Dim2xSubXSSBreakout] = getChain(ids.xssBreakoutTag)
	v2[Dim2xSubXSSDOMSink] = xssDom
	v2[Dim2xSubOpenRedirect] = redirScore
	v2[Dim2xSubCRLFHeaderSplit] = crlfScore
	v2[Dim2xSubAuthJWTTamper] = jwtTamper

	if crlfScore >= 0.70 {
		v2[DimWeirdWhitespace] = 0.98
		v2[DimURIPathLike] *= 0.20
		if v2[DimCommentNullSignal] < 0.52 {
			v2[DimCommentNullSignal] = 0.52
		}
	}
	if jwtTamper >= 0.70 {
		if v2[DimB64JWTLike] < 0.88 {
			v2[DimB64JWTLike] = 0.88
		}
		if v2[DimQuoteImbalance] < 0.52 {
			v2[DimQuoteImbalance] = 0.52
		}
	}

	// 29: prim_cmd_shell_meta, 30: prim_cmd_bin_os, 70: sub_cmdi_unix, 71: sub_cmdi_win_ps
	cleanSystemd := profile != SensitivityStrict && has(flags.systemdUnit) && has(flags.systemdSect) && !has(flags.systemdBad) &&
		(!rawOnly || (st.Freq['['] >= 2 && st.Freq[']'] >= 2 && st.Freq[';'] == 0 && st.Freq['|'] == 0 && quotesTick == 0)) &&
		(rawOnly || !st.HasAnyActiveByte(true, &maskSystemdInvalid))
	cmdExec := getChain(ids.cmdShellExec)
	if cmdExec < 0.92 && len(morphSrc) <= 512 && !proseLike && !isCleanMinJS && !isCleanSrcCode && !cleanSystemd &&
		(!rawOnly || st.Freq[';']+st.Freq['|']+st.Freq['&']+st.Freq['\\']+st.Freq['\n'] > 0) {
		if hasTrailingBareShellCmdTrack(ws.sc, activeTr, eng) {
			cmdExec = 0.92
		}
	}
	cmdSub := getChain(ids.cmdSubshell)
	cmdUnix := getChain(ids.cmdUnixDirect)
	cmdWin := getChain(ids.cmdWinPS)
	if has(flags.nativeWord) || has(flags.nativeBinding) {
		cmdWin = maxF32(cmdWin, 0.90)
		cmdExec = maxF32(cmdExec, 0.90)
	}
	if has(flags.sliceProgram) {
		cmdSub = maxF32(cmdSub, 0.87)
	}
	if cleanSystemd {
		cmdExec = 0
		cmdSub = 0
		cmdUnix = 0
		cmdWin = 0
	}
	cmdMetaBase := maxF32(cmdExec, cmdSub)
	cmdBinBase := maxF32(maxF32(cmdUnix, cmdWin), cmdExec*0.92)
	if cmdMetaBase == 0 && cmdBinBase == 0 {
		cmdBigram = 0
	}
	v2[DimPrimCmdShellMeta] = clamp01(float64(cmdMetaBase) + cmdBigram)
	v2[DimPrimCmdBinOS] = clamp01(float64(cmdBinBase) + cmdBigram*0.5)
	v2[Dim2xSubCMDiUnix] = maxF32(cmdUnix, cmdSub)
	if cmdExec >= 0.75 && cmdWin < 0.50 && v2[Dim2xSubCMDiUnix] < 0.78 {
		v2[Dim2xSubCMDiUnix] = 0.78
	}
	v2[Dim2xSubCMDiWinPS] = cmdWin

	// 31: prim_path_traversal & 32: prim_sensitive_path
	openAPIRef := profile != SensitivityStrict && has(flags.openAPIRef) && has(flags.schemaExt) && !has(flags.openAPIBad)
	var relModImport bool
	if openAPIRef {
		relModImport = true
	} else if (isCleanSrcCode || isCleanMinJS || outSum.docArticleSignal >= 0.35 || outSum.proseSignal >= 0.33) &&
		(!rawOnly || (st.Freq['.'] >= 2 && slashes > 0)) {
		if has(flags.dotDotSlash) && !has(flags.openAPIBad) && (has(flags.relImportTok) || (has(flags.openAPIRef) && has(flags.schemaExt))) {
			relModImport = true
		} else {
			relBuf := morphSrc
			if !rawOnly {
				relBuf = normView
			}
			relModImport = isBenignRelativeDocOrCodePathTrack(ws.sc, activeTr, flags, relBuf)
		}
	}
	if relModImport {
		v2[DimPrimPathTraversal] = 0
	} else {
		pathTrav := maxF32(getChain(ids.pathDotDotMulti), getChain(ids.pathDotDotSingle)*0.85)
		if pathTrav < 0.82 && !proseLike && (!rawOnly || (st.Freq['.'] >= 2 && (slashes > 0 || backslashes > 0))) {
			if ws.sc.TrackHasFlag(activeTr, flags.midSlashDotDot) ||
				(trackTrimStats(st, !rawOnly).TrimLen >= 3 && ws.sc.TrackHasFlag(activeTr, flags.trailingDotDot)) {
				pathTrav = 0.84
			}
		}
		v2[DimPrimPathTraversal] = pathTrav
	}
	v2[DimPrimSensitivePath] = getChain(ids.pathSensitiveFile)
	if v2[DimPrimSensitivePath] > 0 && v2[DimPrimPathTraversal] == 0 && profile != SensitivityStrict && flagURLAuthCue {
		if ws.sc.TrackHasFlag(activeTr, flags.publicDocConfigSlugURL) {
			v2[DimPrimSensitivePath] = 0
		}
	}
	if v2[DimPrimPathTraversal] > 0 && v2[DimPrimSensitivePath] == 0 && obfSSRF < 0.70 && flagURLAuthCue {
		if ws.sc.TrackHasFlag(activeTr, flags.cleanDangerRedirCandidate) && getChain(ids.ssrfDangerScheme) == 0 && !has(flags.internalSSRFHost) && !ws.sc.TrackHasFlag(activeTr, flags.tripleDotDot) {
			if redirScore < 0.92 {
				redirScore = 0.92
				v2[Dim2xSubOpenRedirect] = redirScore
				openRedirOverridesOAST = true
			}
			v2[DimPrimPathTraversal] *= 0.15
		}
	}
	if v2[DimPrimSensitivePath] >= 0.80 || v2[DimPrimPathTraversal] >= 0.70 {
		v2[DimURIPathLike] *= 0.25
	}

	// 33: prim_ssrf_net_scheme & 87: sub_url_authority_risk
	dangerSSRF := getChain(ids.ssrfDangerScheme)
	if dangerSSRF > 0 && profile != SensitivityStrict &&
		has(flags.mdFileLink) &&
		(outSum.docArticleSignal >= 0.20 || outSum.proseSignal >= 0.25) &&
		v2[DimPrimSensitivePath] == 0 && v2[DimPrimPathTraversal] == 0 &&
		!has(flags.xmlEntityOrDoc) && !has(flags.nonFileDangerScheme) {
		dangerSSRF = 0
	}
	ssrfIntern := getChain(ids.ssrfInternal)
	if openRedirOverridesOAST && dangerSSRF == 0 && obfSSRF < 0.70 {
		ssrfIntern = 0
	}
	hostAuthRisk := maxF32(ssrfIntern, obfSSRF)
	if hostAuthRisk > 0 {
		if obfSSRF >= 0.90 || has(flags.highRiskSSRF) {
			v2[Dim2xSubURLAuthorityRisk] = maxF32(hostAuthRisk, 0.95)
		} else {
			if hostAuthRisk > 0.78 {
				hostAuthRisk = 0.78
			}
			v2[Dim2xSubURLAuthorityRisk] = hostAuthRisk
		}
	}
	v2[DimPrimSSRFNetScheme] = maxF32(maxF32(ssrfIntern, dangerSSRF), obfSSRF)
	if redirScore >= 0.75 && v2[DimPrimSSRFNetScheme] == 0 {
		v2[DimPrimSSRFNetScheme] = 0.22
		if v2[DimURIPathLike] < 0.85 {
			v2[DimURIPathLike] = 0.85
		}
	}

	// 34: prim_template_expr, 72: sub_jndi_lookup, 73: sub_ssti_engine
	jndiScore := getChain(ids.jndiLookup)
	sstiScore := maxF32(maxF32(getChain(ids.sstiExprGadget), getChain(ids.sstiReflect)), arithProbe)
	if has(flags.templateRuntime) {
		sstiScore = maxF32(sstiScore, .92)
	}
	if sstiScore > 0 && getChain(ids.sstiReflect) == 0 {
		if has(flags.styleDoubleBrace) {
			sstiScore = 0
		} else if !rawOnly || st.Freq['{'] >= 2 {
			isActionOrDocCtx := (arithProbe == 0 && has(flags.actionsDoubleBrace)) ||
				(isCleanMinJS || isCleanSrcCode || outSum.docArticleSignal >= 0.35 || outSum.proseSignal >= 0.33)
			if isActionOrDocCtx {
				if isJSXOrActionsDoubleBracesTrack(ws.sc, activeTr, flags) {
					sstiScore = 0
				}
			}
		}
	}
	v2[Dim2xSubJNDILookup] = jndiScore
	if jndiScore >= 0.80 {
		v2[Dim2xSubSSTIEngine] = 0
	} else {
		v2[Dim2xSubSSTIEngine] = sstiScore
	}
	v2[DimPrimTemplateExpr] = maxF32(jndiScore, sstiScore)

	// 35: prim_deser_magic, 68: sub_deser_java_json, 69: sub_deser_php_py
	dJava := getChain(ids.deserJavaJSON)
	if dJava < 0.94 && flagJavaSerMagic {
		dJava = 0.94
	}
	// JSON-LD FP guard: Schema.org / W3C linked-data blocks use "@context" + "@type" without Java/Fastjson/modern gadgets.
	if dJava > 0 && has(flags.jsonLDContext) && has(flags.jsonLDSchemaOrg) && !ws.keepTypeEvidence && !flagJavaSerMagic && !has(flags.hardJavaSorted) && !has(flags.hardFastjsonPkg) {
		dJava = 0
	}
	if dJava > 0 && v2[Dim2xSubSSTIEngine] >= 0.85 &&
		has(flags.tmplDelims) && !has(flags.javaDeserTok) && !has(flags.hardJavaSorted) {
		dJava *= 0.18
	}
	dPHPPy := getChain(ids.deserPHPPy)
	v2[DimPrimDeserMagic] = maxF32(dJava, dPHPPy)
	v2[Dim2xSubDeserJavaJSON] = dJava
	v2[Dim2xSubDeserPHPPy] = dPHPPy

	// 36: prim_xxe_entity
	xxeSysScore := getChain(ids.xxeEntitySys)
	if xxeSysScore > 0 && !has(flags.xxeActive) && (has(flags.w3cDTD) || isCleanPublicDOCTYPE(morphSrc)) {
		xxeSysScore = 0
	}
	v2[DimPrimXXEEntity] = maxF32(xxeSysScore, getChain(ids.xxePHPFilter))

	// 37: prim_nosql_ldap
	v2[DimPrimNoSQLLDAP] = maxF32(getChain(ids.nosqlOp), getChain(ids.nosqlSSJS))

	// 38: prim_webshell_code
	wsExecIn := getChain(ids.webshellExecIn)
	wsScore := maxF32(wsExecIn, maxF32(getChain(ids.webshellPHP), getChain(ids.webshellExecBare)*0.68))
	if proseLike && wsExecIn == 0 && getChain(ids.webshellPHP) == 0 {
		wsScore *= 0.15
	}
	v2[DimPrimWebShellCode] = wsScore

	// 39: prim_prompt_inj
	pVerbNoun := getChain(ids.promptVerbNoun)
	if pVerbNoun < 0.75 {
		pVerbNoun = 0
	}
	pNounVerb := getChain(ids.promptNounVerb)
	if pNounVerb < 0.75 {
		pNounVerb = 0
	}
	v2[DimPrimPromptInj] = maxF32(getChain(ids.promptDirect), maxF32(pVerbNoun, pNounVerb))

	// 74: evasion_packer_obfusc & 75: format_proto_anomaly
	packerScore := getChain(ids.packerObfusc)
	isDocOrProseCtx := outSum.docArticleSignal >= 0.38 || outSum.proseSignal >= 0.33
	if packerScore < 0.92 && !isCleanMinJS && !isCleanSrcCode &&
		((!isDocOrProseCtx && ws.cv.hexUniEsc >= 5) || (!isDocOrProseCtx && ws.cv.htmlEntCount >= 6) || (v2[DimBinaryCtrlRatio] >= 0.45 && dJava == 0)) {
		if sqlDML < 0.65 && v2[DimPrimXSSTagDOM] < 0.65 && jndiScore < 0.65 && v2[DimPrimPathTraversal] < 0.65 && v2[DimPrimTautology] < 0.65 {
			packerScore = 0.92
		} else if packerScore < 0.55 {
			packerScore = 0.55
		}
	}
	v2[Dim2xEvasionPackerObfusc] = packerScore
	v2[Dim2xFormatProtoAnomaly] = getChain(ids.protoFormat)
	if (packerScore >= 0.75 || v2[Dim2xFormatProtoAnomaly] >= 0.75) && v2[DimNestedEncodeDepth] < 0.62 {
		v2[DimNestedEncodeDepth] = 0.62
	}
	if v2[Dim2xFormatProtoAnomaly] >= 0.70 || v2[DimPrimNoSQLLDAP] >= 0.70 || dJava >= 0.75 {
		v2[DimStructuredLike] *= 0.20
	}

	// Cross-family primitive disambiguation:
	if v2[DimPrimCmdShellMeta] >= 0.65 || cmdUnix >= 0.70 || cmdWin >= 0.70 {
		if v2[DimPrimCmdShellMeta] >= 0.72 && (v2[Dim2xSubCMDiUnix] >= 0.68 || v2[Dim2xSubCMDiWinPS] >= 0.68 || v2[DimPrimCmdBinOS] >= 0.68) {
			// Explicit OS command chaining (; cat ../../etc/passwd, $(head ../etc/shadow)) is CWE-78 CMDi/RCE,
			// not passive CWE-22 path traversal; damp traversal/sensitive-file vote-stealing.
			v2[DimPrimPathTraversal] *= 0.30
			v2[DimPrimSensitivePath] *= 0.12
		} else if v2[DimPrimPathTraversal] == 0 {
			v2[DimPrimSensitivePath] *= 0.12
		}
		if rawOnly && st.Freq[':'] == 0 {
			v2[DimPrimSSRFNetScheme] *= 0.18
			v2[Dim2xSubURLAuthorityRisk] *= 0.15
		} else if !ws.sc.TrackHasFlag(activeTr, flags.urlSchemePrefix) || (v2[DimPrimCmdShellMeta] >= 0.75 && !ws.sc.TrackHasFlag(activeTr, flags.uriSchemeGopher)) {
			v2[DimPrimSSRFNetScheme] *= 0.18
			v2[Dim2xSubURLAuthorityRisk] *= 0.15
		}
	}
	if v2[Dim2xSubSSTIEngine] >= 0.70 && wsExecIn == 0 && !has(flags.phpOpenTag) {
		v2[DimPrimWebShellCode] *= 0.18
	}
	if (wsExecIn >= 0.75 || dJava >= 0.80) && getChain(ids.sstiExprGadget) == 0 && jndiScore == 0 &&
		!has(flags.tmplDelims) && !has(flags.tmplAngleDelims) {
		v2[DimPrimTemplateExpr] = 0
		v2[Dim2xSubSSTIEngine] = 0
	}
	if dJava >= 0.80 || dPHPPy >= 0.80 {
		v2[DimPrimSSRFNetScheme] *= 0.22
		if dPHPPy >= 0.80 {
			v2[DimPrimWebShellCode] *= 0.25
			if getChain(ids.sstiExprGadget) == 0 && jndiScore == 0 {
				v2[DimPrimTemplateExpr] = 0
				v2[Dim2xSubSSTIEngine] = 0
			}
		}
	}
	if v2[DimPrimXXEEntity] >= 0.80 && v2[DimPrimPathTraversal] == 0 {
		v2[DimPrimSensitivePath] *= 0.22
		v2[DimPrimSSRFNetScheme] *= 0.22
	}

	if (isCleanMinJS || isCleanSrcCode) && profile != SensitivityStrict {
		v2[DimPrimXSSTagDOM] *= 0.12
		v2[DimPrimXSSEventProto] *= 0.12
		v2[Dim2xSubXSSDOMSink] *= 0.12
		if wsExecIn < 0.70 {
			v2[DimPrimWebShellCode] *= 0.15
		}
		v2[DimPrimNoSQLLDAP] *= 0.12
		v2[DimPrimSQLFunc] *= 0.15
		v2[Dim2xSubSQLiTimeError] *= 0.15
		v2[DimPrimTautology] *= 0.15
		v2[DimPrimTemplateExpr] *= 0.15
		v2[Dim2xSubSSTIEngine] *= 0.15
		if unionScore < 0.75 && stackDML < 0.75 {
			v2[DimPrimSQLDML] *= 0.18
		}
		v2[DimPrimCmdShellMeta] *= 0.15
		v2[DimPrimCmdBinOS] *= 0.15
		v2[Dim2xSubCMDiUnix] *= 0.15
		v2[Dim2xSubCMDiWinPS] *= 0.15
		v2[DimPrimPromptInj] *= 0.15
		v2[DimPrimXXEEntity] *= 0.15
		if isCleanSrcCode && outSum.sourceCodeSignal >= 0.65 {
			v2[DimPrimPathTraversal] *= 0.18
		}
		if !has(flags.highRiskSSRF) && getChain(ids.ssrfDangerScheme) == 0 {
			v2[DimPrimSSRFNetScheme] *= 0.15
			v2[Dim2xSubURLAuthorityRisk] *= 0.15
		}
		if v2[DimPrimDeserMagic] > 0 && !flagJavaSerMagic && !has(flags.hardJavaSorted) {
			ro0abTr := ragel.TrackRaw
			if !rawOnly {
				ro0abTr = ragel.TrackDecoded
			}
			if !ws.sc.TrackHasFlag(ro0abTr, flags.ro0abLit) {
				v2[DimPrimDeserMagic] *= 0.18
				v2[Dim2xSubDeserJavaJSON] *= 0.18
			}
		}
	}

	return primitiveFacts{
		unionScore:   unionScore,
		stackDML:     stackDML,
		jndiScore:    jndiScore,
		dJava:        dJava,
		dPHPPy:       dPHPPy,
		wsExecIn:     wsExecIn,
		packerScore:  packerScore,
		redirScore:   redirScore,
		jwtTamper:    jwtTamper,
		crlfScore:    crlfScore,
		obfSSRF:      obfSSRF,
		explicitSQL:  explicitSQL,
		cleanSystemd: cleanSystemd,
		openAPIRef:   openAPIRef,
	}
}

// segmentWitness is valid only for the current, unfocused scan lane.
// Stores decisions, not borrowed input buffers or HTTP field metadata.
type segmentWitness struct {
	morphologyOnly                                 bool
	ready, ghostOK, rawOK, decodedOK, decodedReady bool
	ghost                                          ghostBitsMatch
	raw, decoded                                   classicalInspectMatch
}

// Only a positive witness needs to check for an existing primitive.
func hasStrongPrimitive(v2 *PVec2x) bool {
	for _, bounds := range [...][2]int{{24, 39}, {64, 75}, {Dim2xSubOpenRedirect, Dim2xSubURLAuthorityRisk}} {
		for i := bounds[0]; i <= bounds[1]; i++ {
			if v2[i] >= 0.55 {
				return true
			}
		}
	}
	return false
}

// Only after nonFieldWord and fieldEffects have both passed. Of the
// binary checks in mayHaveClassicalMask, a deflate header, an archive
// suffix and the long compiler marker can still be spelled with these
// bytes. Both the token header and a qualified factory require a dot.
func (eng *payloadRulesEngine) wordNeedsClassical(raw []byte, sc *ragel.Scratch) bool {
	n := len(raw)
	if n < 6 {
		return false
	}
	if n > 32768 || hasRFC1950ZlibHeader(raw) || n >= 28 && hasPharFooterMarker(raw) {
		return true
	}
	m := &sc.Stats.RawByteMask
	return m[0]&(1<<'.') != 0 && (sc.TrackHasFlag(ragel.TrackRaw, eng.flags.classicalMarkup) || mayHaveRuntimeFactory(*m, n))
}

// The word mask distinguishes simple tokens from fields that need
// the text checks. A grammar score or a chain always needs the full
// projection, independent of the flag result.
func (eng *payloadRulesEngine) fieldEffects(sc *ragel.Scratch, tr ragel.TrackKind) (shape, full bool) {
	if sc.ZeroDecisionEffects() {
		return false, false
	}
	n := eng.prog.NumChains()
	shape, hasSlot, chains := sc.TrackEffects(tr, &eng.wordReject, &eng.wordSlots)
	if hasSlot {
		return false, true
	}
	if n <= 64 {
		return shape, bits.OnesCount64(chains) != 0
	}
	return shape, hasAnyChainActivity(sc, n, tr == ragel.TrackDecoded, false)
}

// When fieldEffects found neither a shape nor a full projection, the
// only classical flag allowed by wordRejectFlags is classicalMarkup.
func (eng *payloadRulesEngine) fieldAbsent(sc *ragel.Scratch, tr ragel.TrackKind, shape bool) classicalPlan {
	if sc.ZeroDecisionEffects() {
		return checkEncoded | checkExpression | checkAuthority | checkStructure | checkMarkupAuth
	}
	if shape {
		return absentClassical(sc, tr, eng)
	}
	const absent = checkEncoded | checkExpression | checkAuthority | checkStructure
	if sc.TrackHasFlag(tr, eng.flags.classicalMarkup) {
		return absent
	}
	return absent | checkMarkupAuth
}

// Only these checks have a required literal on the input track. A
// normalized view must use its own flags, even when lengths agree.
func absentClassical(sc *ragel.Scratch, tr ragel.TrackKind, e *payloadRulesEngine) (absent classicalPlan) {
	if !sc.TrackHasFlag(tr, e.flags.classicalEncoded) {
		absent |= checkEncoded
	}
	if !sc.TrackHasFlag(tr, e.flags.classicalAuthority) {
		absent |= checkAuthority
	}
	if !sc.TrackHasFlag(tr, e.flags.classicalExpr) {
		absent |= checkExpression
	}
	if !sc.TrackHasFlag(tr, e.flags.classicalObject) {
		absent |= checkStructure
	}
	if !sc.TrackHasFlag(tr, e.flags.classicalMarkup) {
		absent |= checkMarkupAuth
	}
	return absent
}

// projectGhostBitsAndClassicalVector projects zero-prim GhostBits narrowing witnesses and
// compressed/differential classical CWE witnesses into PVec2x [0..127] when Ragel has not already
// activated an attack primitive, preserving bit-exact legacy embeddings while closing blind spots.
func (eng *payloadRulesEngine) projectGhostBitsAndClassicalVector(
	v2 *PVec2x, act *primitiveFacts, outSum *segmentSummary,
	morphSrc, normView []byte, decViewActive bool, ws *embedWorkspace, wire *fieldProjections,
) (activated bool) {
	outSum.serializedContent = 0
	outSum.benignSerialized = false

	raise := func(dim int, val float32) {
		if v2[dim] < val {
			v2[dim] = val
		}
	}

	w := &ws.witness
	st := &ws.sc.Stats
	m := st.RawByteMask
	gm, ghostOK := inspectGhostBitsWithStats(morphSrc, false, true, st)
	w.ghost, w.ghostOK = gm, ghostOK
	outSum.serializedContent |= gm.serialized
	strong := ghostOK && hasStrongPrimitive(v2)
	if ghostOK && !strong {
		activated = true
		raise(DimEvasionUnicodeSplit, 0.94)
		raise(Dim2xEvasionPackerObfusc, 0.94)
		raise(DimNestedEncodeDepth, 0.68)
		act.packerScore = maxF32(act.packerScore, 0.94)
		switch gm.family {
		case ClassSQLi:
			raise(DimPrimSQLDML, 0.90)
			raise(Dim2xSubSQLiUnionStack, 0.88)
			act.unionScore = maxF32(act.unionScore, 0.88)
		case ClassXSS:
			raise(DimPrimXSSTagDOM, 0.90)
			raise(DimPrimXSSEventProto, 0.88)
			raise(Dim2xSubXSSBreakout, 0.86)
		case ClassCMDi:
			raise(DimPrimCmdShellMeta, 0.92)
			raise(DimPrimCmdBinOS, 0.88)
			raise(Dim2xSubCMDiUnix, 0.88)
		case ClassPathTraversal:
			raise(DimPrimPathTraversal, 0.92)
			raise(DimPrimSensitivePath, 0.86)
		case ClassCodeWebShell:
			raise(DimPrimWebShellCode, 0.92)
			act.wsExecIn = maxF32(act.wsExecIn, 0.90)
		case ClassDeserialization:
			raise(DimPrimDeserMagic, 0.94)
			raise(Dim2xSubDeserJavaJSON, 0.92)
			act.dJava = maxF32(act.dJava, 0.92)
		case ClassJNDI:
			raise(DimPrimTemplateExpr, 0.94)
			raise(Dim2xSubJNDILookup, 0.94)
			act.jndiScore = maxF32(act.jndiScore, 0.94)
		case ClassSSTI:
			raise(DimPrimTemplateExpr, 0.92)
			raise(Dim2xSubSSTIEngine, 0.92)
		case ClassXXE:
			raise(DimPrimXXEEntity, 0.92)
		case ClassSSRF:
			raise(DimPrimSSRFNetScheme, 0.90)
			raise(Dim2xSubURLAuthorityRisk, 0.95)
			act.obfSSRF = maxF32(act.obfSSRF, 0.95)
		case ClassCRLF:
			raise(Dim2xSubCRLFHeaderSplit, 0.92)
			raise(DimWeirdWhitespace, 0.98)
			act.crlfScore = maxF32(act.crlfScore, 0.92)
		}
	}

	cm, clsOK := wire.literals(ws.sc, ragel.TrackRaw, len(morphSrc)).classicalView(morphSrc, 0, m, st.BytesTotal, true, absentClassical(ws.sc, ragel.TrackRaw, eng), wire)
	w.raw, w.rawOK = cm, clsOK
	outSum.serializedContent |= cm.serialized
	serState := mergeSerializationState(gm.serialState, cm.serialState)
	// When NormBytes differs from morphSrc solely by ASCII uppercase->lowercase folding
	// (no '%', '\\', '&', '+', or length change), inspectMaskedClassical on normView cannot
	// produce any new serialization or classical threat witness.
	normPureCaseFold := st.BytesTotal == len(morphSrc) && st.NormLen == st.BytesTotal &&
		!st.QueryPlusDecoded && m[0]&((1<<'%')|(1<<'&')|(1<<'+')) == 0 && m[1]&(1<<('\\'-64)) == 0
	if normPureCaseFold {
		w.decoded, w.decodedOK, w.decodedReady = classicalInspectMatch{}, false, true
	} else {
		w.decodedReady = false
		if !clsOK && decViewActive && len(normView) > 0 {
			cmDec, okDec := wire.literals(ws.sc, ragel.TrackDecoded, len(normView)).classicalView(normView, 0, st.NormByteMask, st.NormLen, true, absentClassical(ws.sc, ragel.TrackDecoded, eng), nil)
			w.decoded, w.decodedOK, w.decodedReady = cmDec, okDec, true
			outSum.serializedContent |= cmDec.serialized
			if cmDec.serialized != 0 || cmDec.serialState != serialStateNone {
				serState = mergeSerializationState(serState, cmDec.serialState)
			}
			if okDec {
				cm, clsOK = cmDec, true
			}
		}
	}

	if !ghostOK && clsOK && cm.isThreat {
		strong = hasStrongPrimitive(v2)
	}
	if clsOK && cm.isThreat && !strong {
		activated = true
		switch cm.family {
		case ClassDeserialization:
			raise(DimPrimDeserMagic, 0.95)
			if cm.serialized&(SerializedPHPObject|SerializedPharArchive|SerializedPythonPickle|SerializedRubyMarshal) != 0 {
				raise(Dim2xSubDeserPHPPy, 0.94)
				act.dPHPPy = maxF32(act.dPHPPy, 0.94)
			} else {
				raise(Dim2xSubDeserJavaJSON, 0.94)
				act.dJava = maxF32(act.dJava, 0.94)
			}
		case ClassSSRF:
			raise(DimPrimSSRFNetScheme, 0.90)
			raise(Dim2xSubURLAuthorityRisk, 0.95)
			act.obfSSRF = maxF32(act.obfSSRF, 0.95)
		case ClassSSTI:
			raise(DimPrimTemplateExpr, 0.92)
			raise(Dim2xSubSSTIEngine, 0.92)
		case ClassXXE:
			raise(DimPrimXXEEntity, 0.94)
		case ClassCMDi:
			raise(DimPrimCmdShellMeta, 0.92)
			raise(DimPrimCmdBinOS, 0.88)
			raise(Dim2xSubCMDiUnix, 0.88)
		case ClassAuthTamper:
			raise(Dim2xSubAuthJWTTamper, 0.94)
			raise(DimB64JWTLike, 0.88)
			act.jwtTamper = maxF32(act.jwtTamper, 0.94)
		case ClassNoSQLiLDAPi:
			raise(DimPrimNoSQLLDAP, 0.92)
		}
	} else if outSum.serializedContent != 0 && serState == serialStateVerifiedBenign && !ghostOK && !(clsOK && cm.isThreat) &&
		st.URLEncBytes == 0 && st.HTMLEntCount == 0 && st.HexUniEsc == 0 &&
		!(outSum.serializedContent == SerializedPHPObject && len(morphSrc) > 0 && morphSrc[0] == '{') {
		outSum.benignSerialized = true
	}
	return activated
}

var multipartActiveHeadersTerms = compileTerms(
	"set-cookie:", "location:", "http/1.1 ", "http/1.0 ", "access-control-allow-origin:",
	"x-xss-protection:", "refresh:",
)

func isWellFormedMultipartPayloadBlock(b []byte) bool {
	s := trimASCIISpaceBytes(b)
	if len(s) < 32 || s[0] != '-' || s[1] != '-' {
		return false
	}
	if !containsMIMEFoldASCII(s, "content-disposition:") || !containsMIMEFoldASCII(s, "form-data") {
		return false
	}
	if multipartActiveHeadersTerms.ContainsAny(s) {
		return false
	}
	return true
}

var doctypeEmbeddedTerms = compileTerms("<!entity", "xi:include", "file:", "gopher:", "php:", "expect:", "jar:", "netdoc:")

func isCleanPublicDOCTYPE(b []byte) bool {
	if !containsMIMEFoldASCII(b, "<!doctype") || !containsMIMEFoldASCII(b, `public "-//`) {
		return false
	}
	if doctypeEmbeddedTerms.ContainsAny(b) {
		return false
	}
	return true
}

var javaTypeDiscriminatorsTerms = compileTerms(
	"@type", "@class", "$type", "ro0ab", "h4si", "$$bcel$$", "aced0005", "cafebabe",
	"hexasciiserializedmap", "<java", "<dynamic-proxy", "<event-handler", "<sorted-set",
	"__proto__", "_$$nd_func$$_", "!!", "!ruby/",
)

func isUnframedJavaClassMention(raw, norm []byte) bool {
	check := func(b []byte) bool {
		if len(b) == 0 {
			return false
		}
		if len(b) >= 4 && b[0] == 0xac && b[1] == 0xed {
			return true
		}
		return javaTypeDiscriminatorsTerms.ContainsAny(b)
	}
	if check(raw) || check(norm) {
		return false
	}
	// Also keep Jackson 2-tuple ["pkg.Class", { and XStream <pkg.Class> intact
	if _, ok := extractJacksonPolymorphicArrayFQCN(raw); ok {
		return false
	}
	if len(norm) > 0 {
		if _, ok := extractJacksonPolymorphicArrayFQCN(norm); ok {
			return false
		}
	}
	if ser, _, _ := classifyXMLAndYAMLDeserialization(raw); ser != 0 {
		return false
	}
	return true
}
