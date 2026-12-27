package secvec

import (
	"math"
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
)

// operatorColumns is owned by one prediction workspace. References to it
// never cross lane delivery or survive in a retained ranking.
type operatorColumns struct {
	scores [maxEmbedChains]float32
	pairs  [ragel.MaxCategories][ragel.MaxCategories]uint16
}

// vectorFrame describes the consumers of a selected span. It contains
// no scanner, source spelling, callback or protocol workspace.
type vectorFrame struct {
	projection                                        payloadProjection
	profile                                           SensitivityProfile
	whole, segment, width, imbalance                  int
	unclosed, fencedDoc, outerJSON, minJS, sourceCode bool
	scores                                            *[maxEmbedChains]float32
	pairs                                             *[ragel.MaxCategories][ragel.MaxCategories]uint16
	zeroChains, magic, primitives                     bool
	transfer                                          [SketchDimCount]float32
	activeText                                        uint64
	view                                              ragel.TrackKind
	act                                               primitiveFacts
	highSSRF, tmpl, hardJava, valid, decoded          bool
}

// Capture the outer evidence before any independent subspan is selected.
func (q *vectorFrame) prepare(in *chainInput, cv *canonicalView, sp SegmentSpan, outSum *segmentSummary, docJSON, reuseCleanSummary bool, dst *operatorColumns) {
	docUnclosedQuote, docBracketImb, profile := q.unclosed, q.imbalance, q.profile
	outSum.inCodeFence = sp.StartsFence || sp.Kind == SegKindMarkdownFence || sp.Kind == SegKindHTMLCodeBlock ||
		(outSum.fencedAtkScore > 0 && outSum.unfencedAtkScore < 0.45)

	// Determine whether fenced examples inside this segment are suppressed by authentic article prose
	lexClean := !docUnclosedQuote && docBracketImb <= 2
	authenticFencedDoc := outSum.fencedAtkScore > 0 && outSum.unfencedAtkScore < 0.45 && !outSum.hardExploit &&
		((outSum.unfencedProseByte >= 450 && outSum.docArticleSignal >= 0.45) || (profile == SensitivityCodeAndDocSafe && outSum.unfencedProseByte >= 64)) &&
		profile != SensitivityStrict

	flags := in.flags
	outerJSON := in.outerJSON(ragel.TrackRaw)
	if q.whole != q.segment {
		outerJSON = docJSON
	}
	decEscOrEncAttack := cv.hasDecoded && (in.actions.Flag(ragel.TrackDecoded, flags.startsMarkupEsc) ||
		(cv.urlEncBytes >= 9 && float64(cv.urlEncBytes)/math.Max(float64(q.segment), 1.0) >= 0.12))
	codeBalanceOK := lexClean || q.segment >= 384 || (q.segment >= 160 && docBracketImb <= 6)
	rawStartsMarkup := in.actions.Flag(ragel.TrackRaw, flags.startsMarkupEsc)
	isCleanMinJS := !outerJSON && !decEscOrEncAttack && codeBalanceOK && !outSum.hardExploit && outSum.packerSignal < 0.45 && outSum.webshellInSignal < 0.55 &&
		outSum.minJSSignal >= 0.48 && q.segment >= 70 && !rawStartsMarkup &&
		!in.actions.Flag(ragel.TrackRaw, flags.minJSSQLBlock)
	isCleanSrcCode := !outerJSON && !decEscOrEncAttack && codeBalanceOK && !outSum.hardExploit && outSum.packerSignal < 0.45 && outSum.webshellInSignal < 0.55 &&
		outSum.sourceCodeSignal >= 0.48 && q.segment >= 48 && !rawStartsMarkup

	// Copy Ragel chain & bigram results onto local fixed arrays BEFORE any needle-focus scan
	// (avoid zeroing 2.3 KiB of stack arrays on the ~95% of HTTP fields with zero chain hits).
	useUnfenced := profile != SensitivityStrict && (authenticFencedDoc || profile == SensitivityCodeAndDocSafe)
	chainScores := &zeroEmbedChainScores
	bg := &zeroEmbedBigram

	hasDec := cv.hasDecoded
	hasB64 := cv.b64Len > 0
	zeroChains := reuseCleanSummary || outSum.zeroChainHits
	if !zeroChains {
		actions := in.actions
		numC := in.numChains
		clear(dst.scores[:min(numC, maxEmbedChains)])
		activeMask := activeChainMask(&actions, hasDec, hasB64)
		if numC < maxEmbedChains {
			activeMask &= (uint64(1) << numC) - 1
		}
		for activeMask != 0 {
			c := bits.TrailingZeros64(activeMask)
			activeMask &= activeMask - 1
			if c >= numC || c >= maxEmbedChains {
				break
			}
			dst.scores[c] = chainActivationScore(&actions, hasDec, hasB64, ragel.ChainID(c), useUnfenced)
		}
		chainScores = &dst.scores
		actions.CategoryPairs(&dst.pairs, hasDec)
		bg = &dst.pairs
	}

	preFocusJavaSerMagic := in.actions.AnyFlag(in.flags.javaSerMagic)
	preFocusB64Sketch := in.stats.B64Sketch12

	q.minJS, q.sourceCode, q.fencedDoc, q.outerJSON = isCleanMinJS, isCleanSrcCode, authenticFencedDoc, outerJSON
	q.zeroChains, q.magic, q.transfer = zeroChains, preFocusJavaSerMagic, preFocusB64Sketch
	q.scores, q.pairs = chainScores, bg
}

func (q *vectorFrame) allowsFocus() bool { return !q.minJS && !q.sourceCode && !q.fencedDoc }
func (q *vectorFrame) wantsWitness(outSum *segmentSummary) bool {
	return !outSum.inCodeFence && q.allowsFocus() && outSum.docArticleSignal < .50
}
func (q *vectorFrame) wantsDocument(outSum *segmentSummary) bool {
	return q.valid && !q.outerJSON && q.allowsFocus() && outSum.docArticleSignal < .50 && q.profile != SensitivityStrict
}

// coordinates emits the statistical and primitive vector. A closed scalar
// has a complete spectrum here. Other fields require finish after any
// declared auxiliary evidence has been supplied.
func (q *vectorFrame) coordinates(pi *primitiveInput, slots *payloadSlotIDs, h float64, outSum *segmentSummary, v2 *PVec2x, pending *pendingSpectrum) (closed bool) {
	flags, cv := pi.flags, pi.cv
	profile, docUnclosedQuote, docBracketImb := q.profile, q.unclosed, q.imbalance
	isCleanMinJS, isCleanSrcCode, authenticFencedDoc, outerJSON := q.minJS, q.sourceCode, q.fencedDoc, q.outerJSON
	chainScores, bg, zeroChains, preFocusJavaSerMagic := q.scores, q.pairs, q.zeroChains, q.magic
	hasDec, hasB64 := cv.hasDecoded, cv.b64Len > 0
	// ==================== Read Online Byte Morphology & Statistical Pass [0..23] ====================
	st := pi.stats
	n := q.width
	origLen := q.whole
	if q.width < q.segment {
		origLen = q.width
	}

	spaces, weirdSpaces, ctrls, highBytes, symbols := st.Spaces, st.WeirdSpaces, st.Ctrls, st.HighBytes, st.Symbols
	slashes, backslashes, quotesSingle, quotesDouble, quotesTick := st.Slashes, st.Backslashes, st.QuotesSingle, st.QuotesDouble, st.QuotesTick
	vowels, alphas := st.Vowels, st.Alphas
	bracketImbalance := st.RawBracketImb
	fn := float64(n)
	validUTF8 := highBytes == 0 || st.ValidUTF8

	rawText := textForm(pi.actions, ragel.TrackRaw, flags)
	activeText := rawText
	x := byteStatistics{stats: st, form: rawForm(pi.actions, flags) | rawText, entropy: h}
	x.projectByteStats(n, origLen, cv.b64Len, v2)
	v2[DimStructuredLike] = structuredLike(
		st, false, rawText,
		pi.actions.Flag(ragel.TrackRaw, flags.xmlCloseTag),
		pi.actions.Flag(ragel.TrackRaw, flags.htmlDocMarkup),
	)
	v2[DimURIPathLike] = uriPathLike(st, rawText, slashes, backslashes, spaces, highBytes)
	v2[DimNaturalTextLike] = computeNaturalTextLike(n, validUTF8, highBytes, alphas, vowels, spaces, symbols)
	rawBin := float64(ctrls) / fn
	if !validUTF8 && highBytes > 0 {
		rawBin += float64(highBytes) / fn
	}
	v2[DimBinaryCtrlRatio] = clamp01(rawBin * 2.5)

	unclosedQ := docUnclosedQuote
	realBImb := docBracketImb
	if q.width < q.whole {
		unclosedQ = quotesSingle%2 == 1 || quotesDouble%2 == 1 || quotesTick%2 == 1
		realBImb = bracketImbalance
	}
	x.projectEncodingAndDelimiters(cv, q.segment, n, unclosedQ, realBImb, v2)

	decViewActive := st.HasDecoded && st.NormLen > 0
	if decViewActive {
		activeText = textForm(pi.actions, ragel.TrackDecoded, flags)
		// Preserve structured/prose/URI morphology when input was URL-encoded in HTTP query/form transport!
		if cv.urlEncBytes >= 3 {
			if ds := structuredLike(
				st, true, activeText,
				pi.actions.Flag(ragel.TrackDecoded, flags.xmlCloseTag),
				pi.actions.Flag(ragel.TrackDecoded, flags.htmlDocMarkup),
			); ds > v2[DimStructuredLike] {
				v2[DimStructuredLike] = ds
			}
			if !outerJSON && st.NormTrim.TrimLen >= 4 && pi.actions.Flag(ragel.TrackDecoded, flags.morphOuterJSON) {
				outerJSON = true
				isCleanMinJS = false
				isCleanSrcCode = false
			}
			projectNormalizedText(st, v2)
		}
	}
	rawOnly := !decViewActive
	activeTr := ragel.TrackRaw
	if !rawOnly {
		activeTr = ragel.TrackDecoded
	}

	// Snapshot Raw / Decoded Ragel Flags and Slots for morphSrc / normView
	flagSQLCommentDash := pi.actions.VisibleFlag(decViewActive, flags.sqlCommentDash)
	flagDoubleDash := pi.actions.VisibleFlag(decViewActive, flags.doubleDash)
	flagHighRiskSSRF := pi.actions.VisibleFlag(decViewActive, flags.highRiskSSRF)
	flagJavaSerMagic := preFocusJavaSerMagic || pi.actions.AnyFlag(flags.javaSerMagic)
	flagTmplDelims := pi.actions.VisibleFlag(decViewActive, flags.tmplDelims)
	flagHardJavaSorted := pi.actions.VisibleFlag(decViewActive, flags.hardJavaSorted)

	arithSlot := pi.actions.Slot(ragel.TrackRaw, slots.arithProbeScore)
	if decViewActive {
		if ds := pi.actions.Slot(ragel.TrackDecoded, slots.arithProbeScore); ds > arithSlot {
			arithSlot = ds
		}
	}
	arithProbe := float32(arithSlot) / 100.0

	commScore := float64(cv.commentHits)*0.40 + float64(cv.nullBytes)*0.70
	commTr := ragel.TrackRaw
	if !rawOnly {
		commTr = ragel.TrackDecoded
	}
	if flagSQLCommentDash || (flagDoubleDash && pi.actions.Flag(commTr, flags.trimSufDoubleDash)) ||
		((!rawOnly || st.Freq['#'] > 0) && trackTrimStats(st, !rawOnly).LastByte == '#') {
		if !pi.actions.Flag(commTr, flags.trimPfxHash) && v2[DimURIPathLike] < 0.85 {
			commScore += 0.55
		}
	}
	if (isCleanMinJS || isCleanSrcCode) && cv.nullBytes == 0 {
		commScore *= 0.18
	}
	v2[DimCommentNullSignal] = clamp01(commScore)
	if spaces+cv.commentHits > 0 {
		v2[DimWeirdWhitespace] = clamp01(float64(weirdSpaces+cv.commentHits) / float64(spaces+cv.commentHits))
	}
	v2[DimEscapeDensity] = clamp01(float64(backslashes+cv.hexUniEsc) / math.Max(fn, 6.0) * 4.0)
	// Without chain activity the operator scores and the merged bigram
	// matrix above are zero. Stand-alone flags, literal syntax, packing
	// and binary density can still change the vector. Document and
	// morphology projections run in both cases.
	var act primitiveFacts
	if !zeroChains || pi.independentPrimitive(v2, arithProbe, flagJavaSerMagic, decViewActive) {
		q.primitives = true
		act = pi.projectPrimitives(v2, outSum, profile, chainScores, bg, activeText, activeTr, arithProbe, flagJavaSerMagic, isCleanMinJS, isCleanSrcCode)
	} else if n <= 64 && q.segment == q.whole && n == q.segment && !hasDec && !hasB64 &&
		!isCleanSrcCode && !isCleanMinJS && !authenticFencedDoc && outSum.docArticleSignal < .50 &&
		!flagTmplDelims && cv.evasionUnicodeHits == 0 && v2[DimNaturalTextLike] < .68 &&
		v2[DimURIPathLike] < .85 && v2[DimStructuredLike] < .85 && !st.HasAnyRawByte(&nonScalarBytes) &&
		activeText&morphologySchemeHTTP == 0 &&
		(st.Freq['-'] < 2 || !cleanEmailOrTimestamp(st, decViewActive, activeText)) {
		// Keep the scan's actual purity, divergence, hash and comment
		// signals. This alphabet has no regex/config lead or whitespace,
		// and the independent primitives and document gates are closed.
		if v2[DimB64JWTLike] >= .85 {
			v2[Dim2xSuppressCleanStruct] = .95
		}
		projectSpectrum(v2, st, n, nil, false, nil, pending)
		return true
	}
	q.minJS, q.sourceCode, q.outerJSON = isCleanMinJS, isCleanSrcCode, outerJSON
	q.highSSRF, q.tmpl, q.hardJava = flagHighRiskSSRF, flagTmplDelims, flagHardJavaSorted
	q.valid, q.decoded, q.view, q.activeText, q.act = validUTF8, decViewActive, activeTr, activeText, act
	return false
}

func (q *vectorFrame) consumeWitness(w *segmentWitness, v2 *PVec2x, outSum *segmentSummary, st *ragel.StreamStats) {
	if w.apply(v2, &q.act, outSum, st) {
		q.primitives = true
	}
	w.ready = q.width == q.segment && st.BytesTotal == q.segment
}

// A stronger committed signal can eliminate the log grammar dependency.
func (q *vectorFrame) mayUseConfig(ids *payloadChainIDs, v2 *PVec2x) bool {
	getChain := func(id ragel.ChainID) float32 { return q.scores[id] }
	act := &q.act
	if getChain(ids.crawlerRobots) >= .75 {
		return false
	}
	return !(q.highSSRF || (q.primitives && (act.unionScore >= 0.72 || act.stackDML >= 0.72 || v2[DimPrimTautology] >= 0.75 ||
		v2[DimPrimSQLFunc] >= 0.75 || v2[DimPrimPathTraversal] >= 0.65 || v2[DimPrimXSSEventProto] >= 0.72 ||
		getChain(ids.xssScriptOpen) >= 0.72 || getChain(ids.xssDangerTagSink) >= 0.75 || v2[DimPrimCmdShellMeta] >= 0.72 ||
		act.jndiScore >= 0.72 || v2[DimPrimTemplateExpr] >= 0.75 || v2[DimPrimXXEEntity] >= 0.75 || act.dJava >= 0.75 || act.dPHPPy >= 0.75 ||
		act.wsExecIn >= 0.72 || getChain(ids.webshellPHP) >= 0.72 || act.packerScore >= 0.75 || v2[Dim2xFormatProtoAnomaly] >= 0.75 ||
		act.jwtTamper >= 0.75 || v2[DimPrimNoSQLLDAP] >= 0.75 || v2[DimPrimPromptInj] >= 0.75 ||
		getChain(ids.ssrfDangerScheme) >= 0.75 || act.redirScore >= 0.75)))
}

type documentScores struct{ regex, log float32 }

func (q *vectorFrame) finish(pi *primitiveInput, slots *payloadSlotIDs, doc documentScores, outSum *segmentSummary, v2 *PVec2x, pending *pendingSpectrum) bool {
	flags, cv, st, ids := pi.flags, pi.cv, pi.stats, pi.ids
	n, spaces, projection := q.width, st.Spaces, q.projection
	validUTF8, activeText, decViewActive, rawOnly, activeTr := q.valid, q.activeText, q.decoded, !q.decoded, q.view
	authenticFencedDoc, isCleanMinJS, isCleanSrcCode := q.fencedDoc, q.minJS, q.sourceCode
	flagTmplDelims, flagHardJavaSorted := q.tmpl, q.hardJava
	bg, zeroChains, primitives, act := q.pairs, q.zeroChains, q.primitives, &q.act
	getChain := func(id ragel.ChainID) float32 { return q.scores[id] }
	regexRuleScore, cfgLogScore := doc.regex, doc.log
	if q.wantsDocument(outSum) {
		if regexRuleScore >= 0.80 {
			for d := 24; d <= 39; d++ {
				v2[d] *= 0.08
			}
			for d := 64; d <= 75; d++ {
				v2[d] *= 0.08
			}
			for d := Dim2xSubOpenRedirect; d <= Dim2xSubURLAuthorityRisk; d++ {
				v2[d] *= 0.08
			}
			v2[DimStructuredLike] = 0.52
			if v2[DimEscapeDensity] < 0.80 {
				v2[DimEscapeDensity] = 0.80
			}
			if v2[DimSymbolRichness] < 0.58 {
				v2[DimSymbolRichness] = 0.58
			}
			if v2[DimSymbolDensity] < 0.26 {
				v2[DimSymbolDensity] = 0.26
			}
			v2[DimBracketNesting] = 0.34
			if v2[DimQuoteImbalance] > 0.22 {
				v2[DimQuoteImbalance] = 0.22
			}
			v2[DimCommentNullSignal] *= 0.15
			v2[DimWeirdWhitespace] *= 0.25
			v2[DimURIPathLike] *= 0.15
			v2[DimNaturalTextLike] *= 0.18
			v2[DimAlphaIdentPurity] *= 0.20
			v2[DimNumericPurity] *= 0.20
			v2[DimNestedEncodeDepth] = 0
			if v2[DimURLEncodeDensity] < 0.70 {
				v2[DimURLEncodeDensity] *= 0.20
			}
			v2[Dim2xSuppressCleanStruct] = 0.98
		} else if getChain(ids.crawlerRobots) < .75 {
			if cfgLogScore >= 0.80 {
				for d := 24; d <= 39; d++ {
					v2[d] *= 0.10
				}
				for d := 64; d <= 75; d++ {
					v2[d] *= 0.10
				}
				for d := Dim2xSubOpenRedirect; d <= Dim2xSubURLAuthorityRisk; d++ {
					v2[d] *= 0.10
				}
				v2[DimStructuredLike] = 0.68
				if v2[DimWeirdWhitespace] < 0.34 {
					v2[DimWeirdWhitespace] = 0.34
				} else if v2[DimWeirdWhitespace] > 0.44 {
					v2[DimWeirdWhitespace] = 0.44
				}
				if v2[DimEscapeDensity] > 0.18 {
					v2[DimEscapeDensity] = 0.18
				}
				if v2[DimNaturalTextLike] < 0.38 {
					v2[DimNaturalTextLike] = 0.38
				} else if v2[DimNaturalTextLike] > 0.50 {
					v2[DimNaturalTextLike] = 0.50
				}
				if v2[DimQuoteImbalance] > 0.20 {
					v2[DimQuoteImbalance] = 0.20
				}
				v2[DimCommentNullSignal] *= 0.15
				v2[DimURIPathLike] *= 0.20
				v2[DimAlphaIdentPurity] *= 0.20
				v2[DimNumericPurity] *= 0.20
				v2[DimNestedEncodeDepth] = 0
				if v2[DimURLEncodeDensity] < 0.70 {
					v2[DimURLEncodeDensity] *= 0.20
				}
				v2[Dim2xSuppressProse] = 0.64
				v2[Dim2xSuppressCleanStruct] = 0.74
			}
		}
	}

	// ==================== Group 1E [60..63]: Traffic Context, System Config & Unicode Evasion ====================
	var maxCorePrim, maxExploitPrim float32
	if primitives {
		// Only the two endpoints of the first group are absent from
		// the core score. The later groups are identical.
		for _, span := range [...][2]int{{25, 39}, {64, 76}, {Dim2xSubOpenRedirect, Dim2xSubURLAuthorityRisk + 1}} {
			for d := span[0]; d < span[1]; d++ {
				if v2[d] > maxCorePrim {
					maxCorePrim = v2[d]
				}
			}
		}
		maxExploitPrim = maxCorePrim
		if v2[24] > maxExploitPrim {
			maxExploitPrim = v2[24]
		}
		if v2[39] > maxExploitPrim {
			maxExploitPrim = v2[39]
		}
	}

	reconScore := getChain(ids.reconScanner)
	if reconScore > 0 {
		competingPrim := maxExploitPrim
		if pi.actions.AnyFlag(flags.vulnAssessProbe) &&
			!pi.actions.AnyFlag(flags.sstiDoubleBraceGadget) && !pi.actions.AnyFlag(flags.hardSSTIStandalone) &&
			getChain(ids.sstiReflect) < 0.70 && pi.actions.Slot(activeTr, slots.arithProbeScore) == 0 {
			competingPrim = 0
			for _, span := range [...][2]int{{24, 40}, {64, 76}, {Dim2xSubOpenRedirect, Dim2xSubURLAuthorityRisk + 1}} {
				for d := span[0]; d < span[1]; d++ {
					if d == DimPrimTemplateExpr || d == Dim2xSubSSTIEngine {
						continue
					}
					if v2[d] > competingPrim {
						competingPrim = v2[d]
					}
				}
			}
		}
		if outSum.inCodeFence || regexRuleScore >= 0.80 || cfgLogScore >= 0.80 ||
			act.cleanSystemd || (act.openAPIRef && competingPrim < 0.35) ||
			isCleanMinJS || isCleanSrcCode || outSum.docArticleSignal >= 0.45 || outSum.proseSignal >= 0.65 {
			reconScore *= 0.08
		} else if competingPrim >= 0.70 || v2[DimPrimSSRFNetScheme] >= 0.70 {
			reconScore *= 0.15
		}
	}
	v2[DimReconScannerSignal] = reconScore

	crawlerRaw := maxF32(getChain(ids.crawlerAgent), getChain(ids.crawlerRobots))
	if crawlerRaw > 0 {
		if maxExploitPrim >= 0.45 || reconScore >= 0.65 || regexRuleScore >= 0.80 {
			crawlerRaw = 0
		}
	}
	v2[DimCrawlerBotSignal] = crawlerRaw
	if crawlerRaw >= 0.70 && act.crlfScore < 0.70 {
		v2[DimWeirdWhitespace] *= 0.15
	}

	if act.cleanSystemd {
		v2[DimBenignConfigSysSignal] = 0.94
	} else if cfgLogScore >= 0.80 {
		v2[DimBenignConfigSysSignal] = 0.90
	} else if act.openAPIRef && maxExploitPrim < 0.35 {
		v2[DimBenignConfigSysSignal] = 0.88
	}

	if cv.evasionUnicodeHits > 0 {
		v2[DimEvasionUnicodeSplit] = clamp01(float64(cv.evasionUnicodeHits) / 3.0)
	}

	// ==================== Benign Genre Suppressors [76..81] ====================
	if reconScore > maxCorePrim {
		maxCorePrim = reconScore
	}

	// 77: suppress_minified_js
	if isCleanMinJS && act.wsExecIn < 0.70 && !flagHardJavaSorted && v2[DimPrimPathTraversal] == 0 && v2[DimPrimSSRFNetScheme] < 0.5 && act.jndiScore == 0 && !(getChain(ids.sstiExprGadget) >= 0.75 && getChain(ids.sstiReflect) >= 0.70) {
		v2[Dim2xSuppressMinifiedJS] = clamp01(0.72 + float64(outSum.minJSSignal)*0.28)
		v2[DimNaturalTextLike] *= 0.25
	}
	// 78: suppress_source_code
	if isCleanSrcCode && act.wsExecIn < 0.70 && !flagHardJavaSorted && v2[DimPrimPromptInj] < 0.45 && v2[DimPrimPathTraversal] < 0.35 && act.jndiScore == 0 && !(getChain(ids.sstiExprGadget) >= 0.75 && getChain(ids.sstiReflect) >= 0.70) {
		v2[Dim2xSuppressSourceCode] = clamp01(0.72 + float64(outSum.sourceCodeSignal)*0.28)
		v2[DimNaturalTextLike] *= 0.25
	}
	// 79: suppress_article_html
	if validUTF8 && regexRuleScore < 0.80 && cfgLogScore < 0.80 && v2[DimPrimPromptInj] < 0.28 && v2[Dim2xEvasionPackerObfusc] < 0.30 {
		if authenticFencedDoc {
			dampBenignDocumentPrimitives(v2)
			v2[Dim2xSuppressArticleHTML] = 0.95
			v2[Dim2xSuppressProse] = 0.88
		} else if outSum.docArticleSignal >= 0.50 && v2[DimPrimXSSEventProto] == 0 && v2[DimPrimXXEEntity] == 0 &&
			getChain(ids.xssDangerTagSink) < 0.70 && getChain(ids.xssScriptOpen) == 0 &&
			act.wsExecIn < 0.70 && getChain(ids.webshellPHP) < 0.70 && act.dJava < 0.75 && act.dPHPPy < 0.75 &&
			(v2[DimNaturalTextLike] >= 0.30 || st.Freq['\n'] >= 2 || (!rawOnly && st.NormNewlines >= 2) || outSum.docArticleSignal >= 0.72) {
			v2[Dim2xSuppressArticleHTML] = clamp01(0.76 + float64(outSum.docArticleSignal)*0.22)
		}
	}
	// 76: suppress_prose
	if !act.explicitSQL && validUTF8 && regexRuleScore < 0.80 && cfgLogScore < 0.80 && crawlerRaw < 0.70 && v2[DimPrimPromptInj] < 0.25 && maxCorePrim < 0.38 && v2[DimQuoteImbalance] < 0.48 &&
		v2[DimCommentNullSignal] < 0.25 && v2[Dim2xEvasionPackerObfusc] < 0.30 && v2[Dim2xFormatProtoAnomaly] < 0.30 {
		suppressPlainText(st, !rawOnly, cv.urlEncBytes >= 3 && maxCorePrim == 0 && v2[DimPrimSQLDML] == 0,
			spacedProse(spaces, !rawOnly, st, outSum.proseSignal), v2)
	}
	// URI suppression can change the prefix only via the high-score
	// identity-purity adjustment below. It never selects a damping
	// genre, and the attack and prose damping thresholds are disjoint.
	maxAtk := maxF32(maxExploitPrim, reconScore)
	needPurity := maxAtk >= 0.70 && v2[DimAlphaIdentPurity] != 0
	if projection == fullProjection || needPurity {
		// 80: suppress_safe_uri
		if regexRuleScore < 0.80 && cfgLogScore < 0.80 && act.crlfScore < 0.70 && reconScore < 0.50 && v2[DimPrimSSRFNetScheme] == 0 && v2[DimPrimPathTraversal] == 0 && v2[DimPrimXSSEventProto] == 0 &&
			v2[DimPrimXSSTagDOM] == 0 && v2[DimQuoteImbalance] < 0.45 && act.redirScore == 0 && maxCorePrim == 0 && v2[DimPrimSQLDML] < 0.35 &&
			act.obfSSRF == 0 && !flagTmplDelims {
			suppressSafeURI(st, decViewActive, activeText, v2)
		}
	}
	// 81: suppress_clean_struct
	if regexRuleScore < 0.80 && cfgLogScore < 0.80 && !flagTmplDelims && maxCorePrim == 0 && v2[DimPrimSQLDML] < 0.35 && v2[DimPrimPromptInj] == 0 && act.dJava == 0 && act.dPHPPy == 0 &&
		v2[Dim2xEvasionPackerObfusc] == 0 && v2[Dim2xFormatProtoAnomaly] == 0 && act.jwtTamper == 0 && v2[Dim2xSuppressArticleHTML] < 0.60 {
		suppressCleanStructure(st, v2)
	}

	// 82: multi_prim_confirm & 83: short_probe_risk
	if (projection == fullProjection && maxAtk >= .35) || needPurity {
		var maxSupp float32
		for d := Dim2xSuppressProse; d <= Dim2xSuppressCleanStruct; d++ {
			if v2[d] > maxSupp {
				maxSupp = v2[d]
			}
		}
		if v2[DimCrawlerBotSignal] > maxSupp {
			maxSupp = v2[DimCrawlerBotSignal]
		}
		if v2[DimBenignConfigSysSignal] > maxSupp {
			maxSupp = v2[DimBenignConfigSysSignal]
		}
		if maxSupp < .35 {
			if projection == fullProjection {
				breakout := math.Max(
					math.Max(float64(v2[DimQuoteImbalance]), float64(v2[DimNestedEncodeDepth])),
					math.Max(float64(v2[DimWeirdWhitespace]), float64(v2[DimCommentNullSignal])),
				)

				v2[Dim2xMultiPrimConfirm] = clamp01(math.Sqrt(float64(maxAtk)*math.Max(breakout, 0.45)) * (1.0 - float64(maxSupp)))
				if (v2[DimPrimSensitivePath] >= 0.80 || v2[DimPrimPathTraversal] >= 0.70) && v2[Dim2xMultiPrimConfirm] < 0.76 {
					v2[Dim2xMultiPrimConfirm] = 0.76
				}
			}
			if maxAtk >= 0.70 {
				v2[DimAlphaIdentPurity] *= 0.15
			}
		}
		if projection == fullProjection && q.width <= 20 && maxAtk >= 0.65 && maxSupp < 0.30 {
			v2[Dim2xShortProbeRisk] = 0.90
		}
	}
	// ==================== Grey-Box Spectrum [40..47] & Opaque Sketch [48..59] ====================
	if zeroChains {
		bg = nil
	}
	var base64 *[SketchDimCount]float32
	if cv.b64Len >= 6 {
		base64 = &q.transfer
	}
	// The scanner state may now describe only a localized subspan.
	if q.width != q.segment {
		pending = nil
	}
	projectSpectrum(v2, st, n, bg, decViewActive, base64, pending)
	return primitives
}
