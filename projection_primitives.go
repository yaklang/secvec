package secvec

import (
	"math"

	"github.com/yaklang/minirehs/ragel"
)

// The numerical projection has no input or parser capability. Raw and
// derived flags are independent, even when the spelling lengths agree.
type primitiveInput struct {
	forms            *ragel.FlagProjection
	shapes           shapeOperands
	stats            *ragel.StreamStats
	cv               *canonicalView
	flags            *payloadFlagIDs
	regs             *payloadRegIDs
	ids              *payloadChainIDs
	independent      *[ragel.FlagWords]uint64
	keepTypeEvidence bool
	actions          ragel.ActionScalars
	docTerms         documentOperands
}

type shapeOperands struct{ original, decoded uint64 }

func (in *primitiveInput) shape(tr ragel.TrackKind) uint64 {
	if in.forms != nil {
		return in.forms.Project(&in.actions, tr)
	}
	if tr == ragel.TrackDecoded {
		return in.shapes.decoded
	}
	return in.shapes.original
}

type documentOperands struct {
	terms     uint64
	available bool
}

func documentOperandsFrom(literals ragel.LiteralProjection) documentOperands {
	m, ok := literals.Mask(projectionDocumentTerms.LiteralMask)
	return documentOperands{m[0], ok}
}
func (in *primitiveInput) documents() projectionDocument {
	return projectedDocument(in.docTerms.terms, in.actions.Flag(ragel.TrackRaw, in.flags.multipartSpan))
}

func (in *primitiveInput) independentPrimitive(v *PVec2x, arithmetic float32, magic, decoded bool) bool {
	return arithmetic != 0 || magic || in.cv.hexUniEsc >= 5 || in.cv.htmlEntCount >= 6 || v[DimBinaryCtrlRatio] >= 0.45 ||
		in.actions.Intersects(ragel.TrackRaw, in.independent) || decoded && in.actions.Intersects(ragel.TrackDecoded, in.independent)
}

// The later document projections also use pre-disambiguation values.
// Retain them separately from the public vector.
type primitiveFacts struct {
	unionScore, stackDML, jndiScore           float32
	dJava, dPHPPy, wsExecIn, packerScore      float32
	redirScore, jwtTamper, crlfScore, obfSSRF float32
	explicitSQL, cleanSystemd, openAPIRef     bool
}

func (in *primitiveInput) projectPrimitives(
	v2 *PVec2x, outSum *segmentSummary,
	profile SensitivityProfile, chainScores *[64]float32,
	bg *[ragel.MaxCategories][ragel.MaxCategories]uint16,
	activeText uint64, activeTr ragel.TrackKind, arithProbe float32,
	flagJavaSerMagic, isCleanMinJS, isCleanSrcCode bool,
) primitiveFacts {
	st, flags, ids := in.stats, in.flags, in.ids
	getChain := func(id ragel.ChainID) float32 { return chainScores[id] }
	rawOnly := activeTr == ragel.TrackRaw
	decViewActive := !rawOnly
	quotesSingle, quotesDouble, quotesTick := st.QuotesSingle, st.QuotesDouble, st.QuotesTick
	totalQuotes := quotesSingle + quotesDouble + quotesTick
	backslashes, slashes, spaces, highBytes, symbols := st.Backslashes, st.Slashes, st.Spaces, st.HighBytes, st.Symbols
	validUTF8 := highBytes == 0 || st.ValidUTF8
	fn := float64(st.BytesTotal)
	// The finished tracks are read-only. Query flags after their chain
	// and profile guards so unrelated rules need no lookups.
	has := func(f ragel.FlagID) bool { return in.actions.VisibleFlag(decViewActive, f) }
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
	if tautRaw > 0 && getChain(ids.sqlQuoteTaut) == 0 && (has(flags.jsEqOrOps) || in.actions.AnyFlag(flags.numericDisplay)) {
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
		if in.actions.Flag(evTr, flags.xmlNsScriptSink) {
			inlineEv = 0.90
		} else if in.actions.Flag(evTr, flags.inlineTagOnEvent) {
			inlineEv = 0.88
		}
		if inlineEv > xssEv {
			xssEv = inlineEv
			if xssTag < 0.72 {
				xssTag = 0.72
			}
		}
	}
	schemeRelJSTarget := in.actions.Flag(activeTr, flags.schemeRelJS)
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
		obfSSRF = float32(in.actions.Register(activeTr, in.regs.obfSSRFRisk)) * 0.01
		obfPublicRedir = float32(in.actions.Register(activeTr, in.regs.obfRedirRisk)) * 0.01
	}
	var crlfScore float32
	if (in.cv.urlEncBytes >= 3 || in.cv.evasionUnicodeHits > 0) && has(flags.hasEncNewline) && in.actions.Flag(ragel.TrackDecoded, flags.crlfSynthHeader) {
		crlfScore = maxF32(getChain(ids.crlfSplit), 0.90)
	} else {
		crlfScore = getChain(ids.crlfSplit)
	}
	if has(flags.headerTransition) {
		crlfScore = maxF32(crlfScore, 0.90)
	}
	if crlfScore < 0.75 || ssrfRaw >= 0.85 || in.documents().multipart {
		crlfScore = 0
	}
	var redirScore float32
	var bareRedir, ctxRedir float32
	if flagURLAuthCue {
		bareRedir = float32(in.actions.Register(activeTr, in.regs.bareOpenRedirScore)) * 0.01
	}
	if has(flags.openRedirHint) && !has(flags.internalSSRFHost) && !has(flags.xmlEntityOrDoc) {
		ctxRedir = redirectScore(in.actions, activeTr, has(flags.oastCanaryHost), in.regs)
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
	if (st.Freq['.'] >= 2 && in.actions.Flag(ragel.TrackRaw, flags.morphTrailingDotJWT)) ||
		(!rawOnly && in.actions.Flag(ragel.TrackDecoded, flags.morphTrailingDotJWT)) {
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
	if cmdExec < 0.92 && st.BytesTotal <= 512 && !proseLike && !isCleanMinJS && !isCleanSrcCode && !cleanSystemd &&
		(!rawOnly || st.Freq[';']+st.Freq['|']+st.Freq['&']+st.Freq['\\']+st.Freq['\n'] > 0) {
		if trailingCommand(in.actions, st, activeTr, flags) {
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
			relModImport = relativeDocument(in.actions, st, activeTr, flags)
		}
	}
	if relModImport {
		v2[DimPrimPathTraversal] = 0
	} else {
		pathTrav := maxF32(getChain(ids.pathDotDotMulti), getChain(ids.pathDotDotSingle)*0.85)
		if pathTrav < 0.82 && !proseLike && (!rawOnly || (st.Freq['.'] >= 2 && (slashes > 0 || backslashes > 0))) {
			if in.actions.Flag(activeTr, flags.midSlashDotDot) ||
				(trackTrimStats(st, !rawOnly).TrimLen >= 3 && in.actions.Flag(activeTr, flags.trailingDotDot)) {
				pathTrav = 0.84
			}
		}
		v2[DimPrimPathTraversal] = pathTrav
	}
	v2[DimPrimSensitivePath] = getChain(ids.pathSensitiveFile)
	if v2[DimPrimSensitivePath] > 0 && v2[DimPrimPathTraversal] == 0 && profile != SensitivityStrict && flagURLAuthCue {
		if in.actions.Flag(activeTr, flags.publicDocConfigSlugURL) {
			v2[DimPrimSensitivePath] = 0
		}
	}
	if v2[DimPrimPathTraversal] > 0 && v2[DimPrimSensitivePath] == 0 && obfSSRF < 0.70 && flagURLAuthCue {
		if in.actions.Flag(activeTr, flags.cleanDangerRedirCandidate) && getChain(ids.ssrfDangerScheme) == 0 && !has(flags.internalSSRFHost) && !in.actions.Flag(activeTr, flags.tripleDotDot) {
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
				if propertyBraces(in.actions, activeTr, flags) {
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
	if dJava > 0 && has(flags.jsonLDContext) && has(flags.jsonLDSchemaOrg) && !in.keepTypeEvidence && !flagJavaSerMagic && !has(flags.hardJavaSorted) && !has(flags.hardFastjsonPkg) {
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
	if xxeSysScore > 0 && !has(flags.xxeActive) && (has(flags.w3cDTD) || in.documents().publicType) {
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
		((!isDocOrProseCtx && in.cv.hexUniEsc >= 5) || (!isDocOrProseCtx && in.cv.htmlEntCount >= 6) || (v2[DimBinaryCtrlRatio] >= 0.45 && dJava == 0)) {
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
		} else if !in.actions.Flag(activeTr, flags.urlSchemePrefix) || (v2[DimPrimCmdShellMeta] >= 0.75 && !in.actions.Flag(activeTr, flags.uriSchemeGopher)) {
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
			if !in.actions.Flag(ro0abTr, flags.ro0abLit) {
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

var equalsOrQuestion = ragel.BuildByteSetMask("=?")

func propertyBraces(a ragel.ActionScalars, tr ragel.TrackKind, flags *payloadFlagIDs) bool {
	return a.Flag(tr, flags.doubleBraceOpen) &&
		!a.Flag(tr, flags.sstiDoubleBraceGadget) &&
		!a.Flag(tr, flags.nonPropDoubleBrace)
}

// trailingCommand checks short command-injection suffixes at EOF using
// pre-evaluated single-pass Ragel suffix/trim/track-state flags and byte masks.
func trailingCommand(a ragel.ActionScalars, st *ragel.StreamStats, tr ragel.TrackKind, f *payloadFlagIDs) bool {
	if a.Flag(tr, f.trailingBareShellCmd) || a.Flag(tr, f.trailingBareShellSuf) {
		return true
	}
	isDec := tr == ragel.TrackDecoded
	bufLen := st.BytesTotal
	if isDec {
		bufLen = st.NormLen
	}
	trim := trackTrimStats(st, isDec)
	if bufLen >= 3 && bufLen <= 32 && trim.TrimLen >= 2 && a.Flag(tr, f.trailingNewlineShellSuf) {
		return true
	}
	if trim.TrimLen < 3 {
		return false
	}
	if a.Flag(tr, f.exactBareIDCmd) {
		return true
	}
	if a.Flag(tr, f.trailingAmpID) && !st.HasAnyActiveByte(isDec, &equalsOrQuestion) {
		return true
	}
	if trim.TrimLen <= 36 && a.Flag(tr, f.trailingEscShellSuf) {
		return true
	}
	if trim.TrimLen <= 38 && a.Flag(tr, f.winNetstatLit) {
		return true
	}
	return false
}

// relativeDocument identifies Markdown relative links [label](../README.md),
// ellipsis routes (.../entries), inline doc code refs `../DESIGN.md`, quoted JS/AMD/CommonJS
// module paths ("../../lib/codemirror", "/../lib/codemirror"), and YAML kustomize paths (- ../rbac)
// when zero sensitive system/config LFI targets follow the ../ prefix (via precomputed Ragel flags).
func relativeDocument(a ragel.ActionScalars, st *ragel.StreamStats, tr ragel.TrackKind, flags *payloadFlagIDs) bool {
	if !a.Flag(tr, flags.hasDotDotSlash) || a.Flag(tr, flags.relPathInvalid) {
		return false
	}
	high := st.HighBytes
	if tr == ragel.TrackDecoded {
		high = st.NormHighBytes
	}
	if a.Flag(tr, flags.relNeedsCJK24) && high < 24 {
		return false
	}
	return true
}

func redirectScore(a ragel.ActionScalars, tr ragel.TrackKind, hasCanary bool, regs *payloadRegIDs) float32 {
	if hasCanary {
		return float32(a.Register(tr, regs.ctxOpenRedirWithCanaryScore)) * 0.01
	}
	return float32(a.Register(tr, regs.ctxOpenRedirNoCanaryScore)) * 0.01
}
