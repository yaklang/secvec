package secvec

import (
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
)

// chainInput names the compiled outputs consumed by segment scoring.
// The source map and any document-local context are separate inputs.
type chainInput struct {
	genreInput
	ids       *payloadChainIDs
	regs      *payloadRegIDs
	numChains int
}

// summarize consumes the same committed chain enclosures and position
// map for document projection, per-segment detection and field ranking.
func (in chainInput) summarize(sp SegmentSpan, init ragel.ContextFlag, outer bool, coords ragel.DecodedCoordinates) (sum segmentSummary, ops int) {
	n := in.stats.BytesTotal
	ops, ctx := in.prepareSummary(n, sp, init, outer, &sum)
	if !sum.zeroChainHits {
		var answer documentAnswers
		if !ctx.empty() {
			answer = resolveDocumentAnswers(in.actions, in.flags, in.ids, ctx, in.stats.HasDecoded)
		}
		in.finishSummary(n, init, coords, answer, &sum)
	}
	return sum, ops
}

func (in *chainInput) hasQueryMark(t ragel.TrackKind) bool {
	if t == ragel.TrackDecoded {
		return in.stats.NormByteMask[0]&(1<<'?') != 0
	}
	return in.stats.RawByteMask[0]&(1<<'?') != 0
}

func operatorHits(a ragel.ActionFacts) int {
	return max(a.CategoryTotal(ragel.TrackRaw, NumOperatorCats), a.CategoryTotal(ragel.TrackDecoded, NumOperatorCats))
}

// A positional question is distinct from its answer. Satisfied demands
// alone can be used to reduce the corresponding segment.
type documentQuestions struct {
	inline                        uint64
	entity, tag, container, recon bool
}

func (q documentQuestions) empty() bool { return q == (documentQuestions{}) }

type documentAnswers struct {
	inline                        uint64
	entity, tag, container, recon bool
}

func (in *chainInput) prepareSummary(width int, sp SegmentSpan, initCtx ragel.ContextFlag, docJSON bool, out *segmentSummary) (int, documentQuestions) {
	*out = segmentSummary{span: sp, docOuterJSON: docJSON, dominantChainID: -1, needleRelFrom: -1, needleRelTo: -1}
	if width == 0 {
		return 0, documentQuestions{}
	}
	st := in.stats
	out.trimLen = st.RawTrim.TrimLen
	hasDec, hasB64 := st.HasDecoded, st.B64Len > 0
	out.hasEnc = hasDec || hasB64
	in.populate(out, false)
	ops := operatorHits(in.actions)
	if !hasAnyChainActivity(&in.actions, in.numChains, hasDec, hasB64) && !in.actions.AnyFlag(in.flags.javaSerMagic) {
		out.zeroChainHits = true
		in.independentSignals(width, sp, initCtx, hasDec, st.HighBytes > 0, out)
		return ops, documentQuestions{}
	}
	q := documentQuestions{}
	if st.Freq['&'] != 0 && st.Freq[';'] != 0 {
		q.entity = in.actions.Chain(ragel.TrackRaw, in.ids.cmdShellExec).Unfenced != 0
	}
	if st.Freq['>'] != 0 {
		q.tag = in.actions.Chain(ragel.TrackRaw, in.ids.xssDangerTagSink).Unfenced != 0
		q.container = in.actions.Chain(ragel.TrackRaw, in.ids.xssBreakoutTag).Unfenced != 0
	}
	if st.Freq['|'] != 0 || st.Freq[96] != 0 || st.Freq['['] != 0 {
		if in.prose(sp, initCtx, out) {
			q.inline = projector.ActiveChainMask(&in.actions, hasDec, false)
			if n := in.ids.numAttackChains; n < 64 {
				q.inline &= (uint64(1) << n) - 1
			}
		}
		q.recon = in.actions.VisibleUnfenced(hasDec, in.flags.vulnAssessProbe)
	}
	return ops, q
}

func (in *chainInput) prose(sp SegmentSpan, initCtx ragel.ContextFlag, out *segmentSummary) bool {
	hasMDPunct := out.docArticleSignal >= 0.35 || out.proseSignal >= 0.30 || in.stats.HighBytes > 0 ||
		in.actions.Flag(ragel.TrackRaw, in.flags.mdBulletOrTableLine) || in.actions.Flag(ragel.TrackRaw, in.flags.mdSOIPipeOrH1) ||
		(in.stats.QuotesTick >= 2 && in.stats.Freq[' '] >= 3 && !in.actions.Flag(ragel.TrackRaw, in.flags.startsMarkupEsc))
	return !sp.StartsFence && (initCtx&ragel.CtxCodeFenceMask) == 0 && !out.outerJSON &&
		(out.unfencedProseByte >= 24 || hasMDPunct)
}

func trackHasChainActivity(a *ragel.ActionFacts, tr ragel.TrackKind, numChains int) bool {
	if numChains <= ragel.DirtyChainWords*64 {
		words := a.ChainWords(tr)
		for w, m := range words {
			for m != 0 {
				cid := ragel.ChainID(w*64 + bits.TrailingZeros64(m))
				m &= m - 1
				if int(cid) < numChains && (a.Chain(tr, cid).Hits > 0 || a.Chain(tr, cid).Depth > 0) {
					return true
				}
			}
		}
		return false
	}
	for c := 0; c < numChains; c++ {
		cid := ragel.ChainID(c)
		if a.Chain(tr, cid).Hits > 0 || a.Chain(tr, cid).Depth > 0 {
			return true
		}
	}
	return false
}

func hasAnyChainActivity(a *ragel.ActionFacts, numChains int, hasDec, hasB64 bool) bool {
	if numChains <= 64 {
		m := projector.ActiveChainMask(a, hasDec, hasB64)
		return m != 0
	}
	if trackHasChainActivity(a, ragel.TrackRaw, numChains) {
		return true
	}
	if hasDec && trackHasChainActivity(a, ragel.TrackDecoded, numChains) {
		return true
	}
	if hasB64 && trackHasChainActivity(a, ragel.TrackBase64, numChains) {
		return true
	}
	return false
}

func trackChainScore(a *ragel.ActionFacts, tk ragel.TrackKind, cid ragel.ChainID, unf bool) float32 {
	c := a.Chain(tk, cid)
	hits, depth := c.Hits, c.Depth
	if unf {
		hits, depth = c.Unfenced, c.UnfencedDepth
	}
	return projector.ChainScore(hits, depth)
}

func chainActivationScore(a *ragel.ActionFacts, hasDec, hasB64 bool, cid ragel.ChainID, unfencedOnly bool) float32 {
	best := trackChainScore(a, ragel.TrackRaw, cid, unfencedOnly)
	if hasDec {
		if s := trackChainScore(a, ragel.TrackDecoded, cid, unfencedOnly); s > best {
			best = s
		}
	}
	if hasB64 {
		if s := trackChainScore(a, ragel.TrackBase64, cid, unfencedOnly); s > best {
			best = s
		}
	}
	return best
}

func (in *chainInput) independentSignals(width int, sp SegmentSpan, initCtx ragel.ContextFlag, hasDec, hasHigh bool, out *segmentSummary) {
	unfenced := (initCtx&ragel.CtxCodeFenceMask) == 0 && !sp.StartsFence
	if unfenced {
		flagURLCue := in.actions.VisibleFlag(hasDec, in.flags.urlAuthCue)
		flagRedirCue := in.actions.VisibleFlag(hasDec, in.flags.openRedirHint)
		flagInternalSSRF := in.actions.VisibleFlag(hasDec, in.flags.internalSSRFHost)
		flagHighRiskSSRF := in.actions.VisibleFlag(hasDec, in.flags.highRiskSSRF)
		flagOASTCanary := in.actions.VisibleFlag(hasDec, in.flags.oastCanaryHost)
		flagXMLDoc := in.actions.VisibleFlag(hasDec, in.flags.xmlEntityOrDoc)
		hasShellDelim := hasDec || in.stats.Freq[';']+in.stats.Freq['|']+in.stats.Freq['&']+in.stats.Freq['\\']+in.stats.Freq['\n'] > 0
		if flagURLCue || flagRedirCue || hasShellDelim {
			activeRedirTr := ragel.TrackRaw
			if hasDec {
				activeRedirTr = ragel.TrackDecoded
			}
			var obfSSRF float32
			if flagURLCue {
				obfSSRF = float32(in.actions.Register(activeRedirTr, in.regs.obfSSRFRisk)) * 0.01
			}
			if width <= 512 {
				var bareRedir, ctxRedir float32
				if flagURLCue {
					bareRedir = float32(in.actions.Register(activeRedirTr, in.regs.bareOpenRedirScore)) * 0.01
				}
				if flagRedirCue && !flagInternalSSRF && !flagXMLDoc {
					ctxRedir = redirectScore(in.actions.Scalars(), activeRedirTr, flagOASTCanary, in.regs)
				}
				if rScore := maxF32(bareRedir, ctxRedir); rScore > out.unfencedAtkScore {
					out.unfencedAtkScore = rScore
					if rScore > out.strictAtkScore {
						out.strictAtkScore = rScore
					}
					out.maxChainDepth = 1.0
					out.dominantChainID = int(in.ids.openRedirect)
					out.needleRelFrom = 0
					out.needleRelTo = int32(width)
				}
				if obfSSRF > 0 {
					adjSSRF := obfSSRF
					if adjSSRF < 0.90 && !in.hasQueryMark(activeRedirTr) && !out.outerJSON &&
						(out.unfencedProseByte >= 24 || out.docArticleSignal >= 0.35 || out.proseSignal >= 0.30 || hasHigh) && !flagHighRiskSSRF {
						adjSSRF *= 0.20
					}
					if adjSSRF > out.unfencedAtkScore {
						out.unfencedAtkScore = adjSSRF
						if adjSSRF > out.strictAtkScore {
							out.strictAtkScore = adjSSRF
						}
						out.maxChainDepth = 1.0
						out.dominantChainID = int(in.ids.ssrfInternal)
						out.needleRelFrom = 0
						out.needleRelTo = int32(width)
					}
				}
				if hasShellDelim && out.unfencedAtkScore < 0.92 && trailingCommand(in.actions.Scalars(), in.stats, activeRedirTr, in.flags) {
					hasMDPunct := out.docArticleSignal >= 0.35 || out.proseSignal >= 0.30 || hasHigh ||
						in.actions.Flag(ragel.TrackRaw, in.flags.mdBulletOrTableLine) || in.actions.Flag(ragel.TrackRaw, in.flags.mdSOIPipeOrH1) ||
						(in.stats.QuotesTick >= 2 && in.stats.Freq[' '] >= 3 && !in.actions.Flag(ragel.TrackRaw, in.flags.startsMarkupEsc))
					isDocProsePara := !out.outerJSON && (out.unfencedProseByte >= 24 || hasMDPunct)
					if !isDocProsePara {
						out.unfencedAtkScore = 0.92
						if out.strictAtkScore < 0.92 {
							out.strictAtkScore = 0.92
						}
						out.maxChainDepth = 1.0
						out.dominantChainID = int(in.ids.cmdShellExec)
						out.needleRelFrom = int32(maxInt(0, width-12))
						out.needleRelTo = int32(width)
					}
				}
			}
			if obfSSRF >= 0.88 || (hasDec && flagURLCue && float32(in.actions.Register(ragel.TrackRaw, in.regs.obfSSRFRisk))*0.01 >= 0.88) {
				out.hardExploit = true
			}
		}
	}
}

func (in *chainInput) finishSummary(width int, initCtx ragel.ContextFlag, coords ragel.DecodedCoordinates, support documentAnswers, out *segmentSummary) {
	sp := out.span
	hasDec, hasB64 := in.stats.HasDecoded, in.stats.B64Len > 0
	javaMagic := in.actions.AnyFlag(in.flags.javaSerMagic)
	isDocProsePara := in.prose(sp, initCtx, out)
	isDocOrCodeCtx := isDocProsePara || (!sp.StartsFence && !out.outerJSON &&
		(out.minJSSignal >= 0.25 || out.sourceCodeSignal >= 0.25 || in.stats.Freq['\n'] >= 2))
	numAtkChains := int(in.ids.numAttackChains)
	var bestRawUnf float32
	var bestUnfDepth float32

	hasDotSleepOnly := in.actions.Flag(ragel.TrackRaw, in.flags.dotSleep) && !in.actions.Flag(ragel.TrackRaw, in.flags.sqlSleepCall)
	var jsxOrActionsChecked, jsxOrActionsVal bool

	flagHighRiskSSRF := in.actions.VisibleFlag(hasDec, in.flags.highRiskSSRF)
	flagNonFileDangerScheme := in.actions.VisibleFlag(hasDec, in.flags.nonFileDangerScheme)
	flagHighRiskFile := in.actions.VisibleFlag(hasDec, in.flags.highRiskFile)

	activeMask := projector.ActiveChainMask(&in.actions, hasDec, hasB64)
	if numAtkChains < 64 {
		activeMask &= (uint64(1) << numAtkChains) - 1
	}

	for activeMask != 0 {
		c := bits.TrailingZeros64(activeMask)
		activeMask &= activeMask - 1
		if c >= numAtkChains {
			break
		}
		cid := ragel.ChainID(c)
		rawStrictBase := chainActivationScore(&in.actions, hasDec, hasB64, cid, false)
		if rawStrictBase == 0 {
			continue
		}
		rawUnfBase := chainActivationScore(&in.actions, hasDec, hasB64, cid, true)
		weight := float32(1.0)
		rawUnfHits := in.actions.Chain(ragel.TrackRaw, cid).Unfenced
		rawSF, rawST := in.actions.UnfencedSpan(ragel.TrackRaw, cid)

		// Universal structural guards (apply across all segments before genre weighting):
		// 1. HTML entity semicolon guard: "&#34;chown&#34;" must never match ";chown&" in cmd_shell_exec
		if cid == in.ids.cmdShellExec && rawUnfHits > 0 &&
			support.entity {
			weight = 0.05
		}
		// 2. Non-script HTML tag (<img ... />, <video ... />) that closed '>' before prose mentions fetch()/location,
		//    or normal nested HTML container <a href="..."><img src="..." /></a> without <script/on*=/javascript:
		if cid == in.ids.xssDangerTagSink && rawUnfHits > 0 {
			if support.tag {
				weight = 0.12
			}
		}
		if cid == in.ids.xssBreakoutTag && rawUnfHits > 0 {
			if support.container {
				weight = 0.12
			}
		}
		// 3. React/MDX JSX prop={{ ... }} or GitHub Actions ${{ ... }} without SSTI gadgets
		if cid == in.ids.sstiExprGadget {
			if !jsxOrActionsChecked {
				jsxOrActionsChecked = true
				jsxOrActionsVal = in.actions.Flag(ragel.TrackRaw, in.flags.styleDoubleBrace) ||
					in.actions.Flag(ragel.TrackRaw, in.flags.actionsDoubleBrace) ||
					propertyBraces(in.actions.Scalars(), ragel.TrackRaw, in.flags) ||
					(hasDec && propertyBraces(in.actions.Scalars(), ragel.TrackDecoded, in.flags))
			}
			if jsxOrActionsVal {
				weight = 0.12
			}
		}
		// 4. Go/Java/Python method calls like time.Sleep(...) or Thread.sleep(...) are not SQL SLEEP()
		if (cid == in.ids.sqlTimeDirect || cid == in.ids.sqlTimeBlind) && hasDotSleepOnly {
			weight = 0.05
		}
		// 5. Benign JSON-LD ("@context" + "schema.org") on raw or decoded track is not
		// a Java/Fastjson deserialization chain unless a Java gadget/magic is present.
		if cid == in.ids.deserJavaJSON &&
			in.actions.VisibleUnfenced(hasDec, in.flags.jsonLDContext) &&
			in.actions.VisibleUnfenced(hasDec, in.flags.jsonLDSchemaOrg) &&
			!javaMagic &&
			!in.actions.VisibleUnfenced(hasDec, in.flags.hardJavaSorted) &&
			!in.actions.VisibleUnfenced(hasDec, in.flags.hardFastjsonPkg) {
			weight = 0
		}

		if (cid == in.ids.pathDotDotSingle || cid == in.ids.pathDotDotMulti) && isDocOrCodeCtx {
			if relativeDocument(in.actions.Scalars(), in.stats, ragel.TrackRaw, in.flags) {
				weight = 0.15
			}
		} else if cid == in.ids.webshellExecBare {
			weight = 0.58
			if isDocProsePara {
				weight = 0.22
			}
		} else if cid == in.ids.sqlSelectFrom {
			if rawUnfHits == 0 && (!hasDec || in.actions.Chain(ragel.TrackDecoded, cid).Unfenced == 0) {
				weight = 0.45
			} else if isDocProsePara && ((in.stats.QuotesSingle == 0 && in.stats.QuotesDouble == 0 && in.stats.Freq[';'] == 0) || support.inline&(uint64(1)<<cid) != 0) {
				weight = 0.22
			}
		} else if isDocProsePara && weight > 0.25 {
			inInlineCode := support.inline&(uint64(1)<<cid) != 0
			switch cid {
			case in.ids.ssrfInternal, in.ids.ssrfDangerScheme:
				mdLocalFileLink := cid == in.ids.ssrfDangerScheme &&
					in.actions.Flag(ragel.TrackRaw, in.flags.mdFileLink) &&
					in.actions.Chain(ragel.TrackRaw, in.ids.pathSensitiveFile).Unfenced == 0 &&
					in.actions.Chain(ragel.TrackRaw, in.ids.pathDotDotSingle).Unfenced == 0 &&
					!in.actions.Flag(ragel.TrackRaw, in.flags.xmlEntityOrDoc) &&
					!flagNonFileDangerScheme
				bareNoHost := !inInlineCode && !mdLocalFileLink && cid == in.ids.ssrfDangerScheme &&
					!in.actions.Flag(ragel.TrackRaw, in.flags.dangerSchemeWithHost)
				if inInlineCode || mdLocalFileLink || (cid == in.ids.ssrfInternal && !flagHighRiskSSRF) || bareNoHost {
					weight = 0.20
				}
			case in.ids.pathDotDotSingle, in.ids.pathDotDotMulti:
				if inInlineCode {
					weight = 0.18
				}
			case in.ids.pathSensitiveFile:
				if inInlineCode ||
					((in.actions.Chain(ragel.TrackRaw, in.ids.pathDotDotSingle).Unfenced == 0 || relativeDocument(in.actions.Scalars(), in.stats, ragel.TrackRaw, in.flags)) &&
						(!hasDec || in.actions.Chain(ragel.TrackDecoded, in.ids.pathDotDotSingle).Unfenced == 0) &&
						(!flagHighRiskFile || in.proseFile())) {
					weight = 0.20
				}
			case in.ids.nosqlOp:
				if inInlineCode || !in.actions.Flag(ragel.TrackRaw, in.flags.nosqlActivePunct) {
					weight = 0.20
				}
			case in.ids.cmdUnixDirect:
				isContainerCLI := (inInlineCode || in.actions.Flag(ragel.TrackRaw, in.flags.containerCLICmd)) &&
					in.stats.Freq[';'] == 0 && in.stats.Freq['|'] == 0 && in.stats.Freq['&'] == 0
				if inInlineCode || isContainerCLI || !in.actions.Flag(ragel.TrackRaw, in.flags.hardUnixShellTok) {
					weight = 0.20
				}
			case in.ids.cmdShellExec, in.ids.cmdSubshell, in.ids.cmdWinPS:
				if inInlineCode {
					weight = 0.18
				}
			case in.ids.xssBreakoutTag, in.ids.xssEventAttr, in.ids.xssDangerTagSink, in.ids.xssDOMSink, in.ids.xssPseudoProto, in.ids.xssScriptOpen, in.ids.xssDirectCall:
				if inInlineCode {
					weight = 0.18
				}
			case in.ids.openRedirect:
				if inInlineCode || in.actions.Flag(ragel.TrackRaw, in.flags.httpTripleSlash) {
					weight = 0.18
				}
			case in.ids.jndiLookup:
				if inInlineCode || in.actions.Flag(ragel.TrackRaw, in.flags.htmlEscJNDILit) {
					weight = 0.20
				}
			case in.ids.sqlTimeDirect, in.ids.sqlTimeBlind, in.ids.sqlErrorSys:
				if inInlineCode {
					weight = 0.20
				} else if cid == in.ids.sqlTimeDirect && in.stats.QuotesSingle == 0 && in.stats.QuotesDouble == 0 && in.stats.Freq[';'] == 0 &&
					!in.actions.Flag(ragel.TrackRaw, in.flags.sqlBoolOrSelectSpace) {
					if !in.actions.Flag(ragel.TrackRaw, in.flags.numericSleepCall) || in.proseSleep() {
						weight = 0.20
					}
				}
			case in.ids.sstiReflect:
				if inInlineCode || (!in.actions.Flag(ragel.TrackRaw, in.flags.tmplDelims) && !in.actions.Flag(ragel.TrackRaw, in.flags.erbOpenTag)) {
					weight = 0.20
				}
			case in.ids.sqlStackedDML:
				if inInlineCode || in.actions.Flag(ragel.TrackRaw, in.flags.sqlSemiUpdateTick) ||
					!in.actions.Flag(ragel.TrackRaw, in.flags.sqlDDLOrWaitfor) {
					weight = 0.20
				}
			case in.ids.sqlMutateTarget:
				if inInlineCode || in.stats.Freq['='] == 0 || in.actions.Flag(ragel.TrackRaw, in.flags.proseToSet) {
					weight = 0.20
				}
			case in.ids.sqlQuoteTaut, in.ids.sqlBareTaut, in.ids.xxePHPFilter:
				if inInlineCode {
					weight = 0.18
				}
			case in.ids.sstiExprGadget:
				if !jsxOrActionsChecked {
					jsxOrActionsChecked = true
					jsxOrActionsVal = in.actions.Flag(ragel.TrackRaw, in.flags.styleDoubleBrace) ||
						in.actions.Flag(ragel.TrackRaw, in.flags.actionsDoubleBrace) ||
						propertyBraces(in.actions.Scalars(), ragel.TrackRaw, in.flags) ||
						(hasDec && propertyBraces(in.actions.Scalars(), ragel.TrackDecoded, in.flags))
				}
				if inInlineCode || jsxOrActionsVal ||
					in.placeholder(ragel.TrackRaw) ||
					(hasDec && in.placeholder(ragel.TrackDecoded)) {
					weight = 0.15
				}
			case in.ids.deserJavaJSON, in.ids.deserPHPPy:
				if inInlineCode || (cid == in.ids.deserJavaJSON && !in.actions.Flag(ragel.TrackRaw, in.flags.hardJavaSorted) &&
					!in.actions.Flag(ragel.TrackRaw, in.flags.hardFastjsonType) &&
					!in.actions.Flag(ragel.TrackRaw, in.flags.escapedFastjsonType)) {
					weight = 0.20
				}
			case in.ids.crlfSplit, in.ids.authJWTTamper, in.ids.protoFormat, in.ids.promptDirect, in.ids.promptVerbNoun, in.ids.promptNounVerb:
				if inInlineCode || (cid == in.ids.promptDirect && width >= 320 &&
					!in.actions.Flag(ragel.TrackRaw, in.flags.promptImperativeTok)) {
					weight = 0.18
				}
			}
		}

		// Multi-step high-certainty exploit chains get a slight tie-breaker bonus (+0.05) so bestOutlierIdx
		// always selects the true embedded exploit needle over any incidental 1-step prose match!
		switch cid {
		case in.ids.sqlUnionCore, in.ids.sqlTimeBlind, in.ids.xssDangerTagSink, in.ids.xssScriptOpen, in.ids.xssBreakoutTag,
			in.ids.cmdShellExec, in.ids.pathDotDotMulti, in.ids.jndiLookup, in.ids.xxeEntitySys,
			in.ids.webshellPHP, in.ids.webshellExecIn:
			if weight >= 0.95 {
				weight = 1.05
			}
		}

		rawStrict := rawStrictBase * weight
		rawUnf := rawUnfBase * weight
		sStrict := clamp01(float64(rawStrict))
		sUnf := clamp01(float64(rawUnf))

		dRaw := in.actions.Chain(ragel.TrackRaw, cid).Depth
		if hasDec {
			if dDec := in.actions.Chain(ragel.TrackDecoded, cid).Depth; dDec > dRaw {
				dRaw = dDec
			}
		}
		if dRaw > out.maxChainDepth {
			out.maxChainDepth = dRaw
		}
		if sStrict > out.strictAtkScore {
			out.strictAtkScore = sStrict
		}
		if in.actions.Chain(ragel.TrackRaw, cid).Fenced > 0 && sStrict > out.fencedAtkScore {
			out.fencedAtkScore = sStrict
		}
		if rawUnf > bestRawUnf || (rawUnf > 0 && rawUnf == bestRawUnf && dRaw > bestUnfDepth) {
			bestRawUnf = rawUnf
			bestUnfDepth = dRaw
			out.unfencedAtkScore = sUnf
			out.dominantChainID = c
			decUnfHits := uint16(0)
			var decSF, decST int32
			if hasDec {
				decUnfHits = in.actions.Chain(ragel.TrackDecoded, cid).Unfenced
				decSF, decST = in.actions.UnfencedSpan(ragel.TrackDecoded, cid)
			}
			if rawUnfHits > 0 && rawSF >= 0 {
				out.needleRelFrom = rawSF
				out.needleRelTo = rawST
				out.needleFromDecoded = false
			} else if decUnfHits > 0 && decSF >= 0 {
				rFrom, rTo := coords.Original(int(decSF), int(decST))
				out.needleRelFrom = int32(rFrom)
				out.needleRelTo = int32(rTo)
				out.needleFromDecoded = true
			} else if rawSF >= 0 {
				out.needleRelFrom = rawSF
				out.needleRelTo = rawST
				out.needleFromDecoded = false
			}
		}
	}

	if width <= 512 && (initCtx&ragel.CtxCodeFenceMask) == 0 && !sp.StartsFence {
		flagURLCue := in.actions.VisibleFlag(hasDec, in.flags.urlAuthCue)
		flagRedirCue := in.actions.VisibleFlag(hasDec, in.flags.openRedirHint)
		flagInternalSSRF := in.actions.VisibleFlag(hasDec, in.flags.internalSSRFHost)
		flagOASTCanary := in.actions.VisibleFlag(hasDec, in.flags.oastCanaryHost)
		flagXMLDoc := in.actions.VisibleFlag(hasDec, in.flags.xmlEntityOrDoc)
		hasShellDelim := hasDec || in.stats.Freq[';']+in.stats.Freq['|']+in.stats.Freq['&']+in.stats.Freq['\\']+in.stats.Freq['\n'] > 0
		if flagURLCue || flagRedirCue || hasShellDelim {
			activeRedirTr := ragel.TrackRaw
			if hasDec {
				activeRedirTr = ragel.TrackDecoded
			}
			var bareRedir, ctxRedir float32
			if flagURLCue {
				bareRedir = float32(in.actions.Register(activeRedirTr, in.regs.bareOpenRedirScore)) * 0.01
			}
			if flagRedirCue && !flagInternalSSRF && !flagXMLDoc {
				ctxRedir = redirectScore(in.actions.Scalars(), activeRedirTr, flagOASTCanary, in.regs)
			}
			if rScore := maxF32(bareRedir, ctxRedir); rScore > out.unfencedAtkScore {
				out.unfencedAtkScore = rScore
				if rScore > out.strictAtkScore {
					out.strictAtkScore = rScore
				}
				if out.maxChainDepth < 1.0 {
					out.maxChainDepth = 1.0
				}
				out.dominantChainID = int(in.ids.openRedirect)
				out.needleRelFrom = 0
				out.needleRelTo = int32(width)
			}
			if flagURLCue {
				if obfSSRF := float32(in.actions.Register(activeRedirTr, in.regs.obfSSRFRisk)) * 0.01; obfSSRF > 0 {
					if isDocProsePara && obfSSRF < 0.90 && !in.hasQueryMark(activeRedirTr) && !flagHighRiskSSRF {
						obfSSRF *= 0.20
					}
					if obfSSRF > out.unfencedAtkScore {
						out.unfencedAtkScore = obfSSRF
						if obfSSRF > out.strictAtkScore {
							out.strictAtkScore = obfSSRF
						}
						if out.maxChainDepth < 1.0 {
							out.maxChainDepth = 1.0
						}
						out.dominantChainID = int(in.ids.ssrfInternal)
						out.needleRelFrom = 0
						out.needleRelTo = int32(width)
					}
				}
			}
			if !isDocProsePara && hasShellDelim && out.unfencedAtkScore < 0.92 && trailingCommand(in.actions.Scalars(), in.stats, activeRedirTr, in.flags) {
				out.unfencedAtkScore = 0.92
				if out.strictAtkScore < 0.92 {
					out.strictAtkScore = 0.92
				}
				if out.maxChainDepth < 1.0 {
					out.maxChainDepth = 1.0
				}
				out.dominantChainID = int(in.ids.cmdShellExec)
				out.needleRelFrom = int32(maxInt(0, width-12))
				out.needleRelTo = int32(width)
			}
		}
	}

	if javaMagic {
		if out.strictAtkScore < 0.94 {
			out.strictAtkScore = 0.94
		}
		if (initCtx&ragel.CtxCodeFenceMask) == 0 && !sp.StartsFence && out.unfencedAtkScore < 0.94 {
			out.unfencedAtkScore = 0.94
			out.dominantChainID = int(in.ids.deserJavaJSON)
			idx := int(in.actions.Register(ragel.TrackRaw, in.regs.javaSerMagicOffset)) - 1
			if idx < 0 {
				idx = 0
			}
			out.needleRelFrom = int32(idx)
			out.needleRelTo = int32(minInt(width, idx+32))
		}
		if out.maxChainDepth < 1.0 {
			out.maxChainDepth = 1.0
		}
	}

	// Vulnerability assessment probes (canary markers, unrendered scanner macros, truncated probe templates)
	// yield unconditionally when any real exploit chain matched, and never activate in fenced/code/article contexts.
	if out.unfencedAtkScore < 0.70 && (initCtx&ragel.CtxCodeFenceMask) == 0 && !sp.StartsFence &&
		(!isDocProsePara || out.docOuterJSON) && out.docArticleSignal < 0.40 && out.sourceCodeSignal < 0.40 && out.minJSSignal < 0.40 &&
		in.actions.VisibleUnfenced(hasDec, in.flags.vulnAssessProbe) &&
		!support.recon {
		out.unfencedAtkScore = 0.88
		if out.strictAtkScore < 0.88 {
			out.strictAtkScore = 0.88
		}
		if out.maxChainDepth < 1.0 {
			out.maxChainDepth = 1.0
		}
		out.dominantChainID = int(in.ids.reconScanner)
		rawSF, rawST := in.actions.UnfencedSpan(ragel.TrackRaw, in.ids.reconScanner)
		if rawSF >= 0 && rawST > rawSF {
			out.needleRelFrom, out.needleRelTo, out.needleFromDecoded = rawSF, rawST, false
		} else if hasDec {
			if decSF, decST := in.actions.UnfencedSpan(ragel.TrackDecoded, in.ids.reconScanner); decSF >= 0 && decST > decSF {
				rf, rt := coords.Original(int(decSF), int(decST))
				out.needleRelFrom, out.needleRelTo, out.needleFromDecoded = int32(rf), int32(rt), true
			}
		}
		if out.needleRelFrom < 0 {
			out.needleRelFrom, out.needleRelTo = 0, int32(width)
		}
	}

	// Keep packerSignal strictly tied to explicit packerObfusc rules (JSFuck / p,a,c,k / [char] / dense shellcode)
	// so JS regex char-ranges like /[\x00-\x1f]/ never suppress MinifiedJSCoherence!
	out.packerSignal = chainActivationScore(&in.actions, hasDec, hasB64, in.ids.packerObfusc, false)
	out.protoFmtSignal = chainActivationScore(&in.actions, hasDec, hasB64, in.ids.protoFormat, false)
	out.webshellInSignal = chainActivationScore(&in.actions, hasDec, hasB64, in.ids.webshellExecIn, false)
	out.hardExploit = in.hardEvidence(initCtx, sp, hasDec, hasB64, out.packerSignal)
}

func (in *chainInput) hardEvidence(
	initCtx ragel.ContextFlag,
	sp SegmentSpan,
	hasDec, hasB64 bool,
	packerSignal float32,
) bool {
	if (initCtx&ragel.CtxCodeFenceMask) != 0 || sp.StartsFence {
		return false
	}
	if packerSignal >= 0.65 {
		return true
	}
	if in.actions.VisibleUnfenced(hasDec, in.flags.urlAuthCue) {
		if float32(in.actions.Register(ragel.TrackRaw, in.regs.obfSSRFRisk))*0.01 >= 0.88 ||
			(hasDec && float32(in.actions.Register(ragel.TrackDecoded, in.regs.obfSSRFRisk))*0.01 >= 0.88) {
			return true
		}
	}
	// Test membership before consulting the depth and completion counters.
	// Any track can supply the score, including a partial unfenced match.
	active := projector.ActiveChainMask(&in.actions, hasDec, hasB64)
	score := func(cid ragel.ChainID) float32 {
		if cid < 64 && active&(uint64(1)<<cid) == 0 {
			return 0
		}
		return chainActivationScore(&in.actions, hasDec, hasB64, cid, true)
	}
	if score(in.ids.jndiLookup) >= 0.65 ||
		(score(in.ids.sstiExprGadget) >= 0.75 && score(in.ids.sstiReflect) >= 0.70) ||
		in.actions.VisibleUnfenced(hasDec, in.flags.hardSSTIStandalone) ||
		score(in.ids.webshellPHP) >= 0.65 ||
		score(in.ids.webshellExecIn) >= 0.65 ||
		in.actions.VisibleUnfenced(hasDec, in.flags.hardSQLStandalone) ||
		(in.actions.VisibleUnfenced(hasDec, in.flags.tsqlDeclareVar) &&
			in.actions.VisibleUnfenced(hasDec, in.flags.tsqlTypeVar) &&
			in.actions.VisibleUnfenced(hasDec, in.flags.tsqlAssignVar)) {
		return true
	}
	if score(in.ids.xxeEntitySys) >= 0.65 && in.actions.VisibleUnfenced(hasDec, in.flags.hardXXE) {
		return true
	}
	if score(in.ids.deserPHPPy) >= 0.70 && in.actions.VisibleUnfenced(hasDec, in.flags.hardDeserPHPPy) {
		return true
	}
	if score(in.ids.cmdWinPS) >= 0.65 && in.actions.VisibleUnfenced(hasDec, in.flags.hardCmdWin) {
		return true
	}
	if (score(in.ids.cmdShellExec) >= 0.70 || score(in.ids.cmdUnixDirect) >= 0.70) &&
		in.actions.VisibleUnfenced(hasDec, in.flags.hardCmdUnix) {
		return true
	}
	if score(in.ids.sqlUnionCore) >= 0.70 || score(in.ids.sqlTimeBlind) >= 0.70 || score(in.ids.sqlStackedDML) >= 0.70 {
		if score(in.ids.sqlUnionCore) >= 0.85 && in.actions.VisibleUnfenced(hasDec, in.flags.hardSQLUnionNull) {
			return true
		}
		if in.actions.VisibleUnfenced(hasDec, in.flags.hardSQLCore) &&
			(in.stats.QuotesSingle > 0 || in.stats.QuotesDouble > 0 || (hasDec && in.stats.HasAnyActiveByte(true, &maskQuotesSingleDouble))) &&
			(in.actions.VisibleUnfenced(hasDec, in.flags.hardSQLConfirm) || score(in.ids.sqlUnionCore) >= 0.85) {
			return true
		}
	}
	if (score(in.ids.xssScriptOpen) >= 0.75 || score(in.ids.xssBreakoutTag) >= 0.75 || score(in.ids.xssDangerTagSink) >= 0.75) &&
		(in.actions.VisibleUnfenced(hasDec, in.flags.hardXSS) ||
			(in.actions.VisibleUnfenced(hasDec, in.flags.ieXMLDataIslandOpen) &&
				in.actions.VisibleUnfenced(hasDec, in.flags.ieXMLDataIslandSrc) &&
				in.actions.VisibleUnfenced(hasDec, in.flags.ieXMLDataIslandID))) {
		return true
	}
	if score(in.ids.deserJavaJSON) >= 0.75 {
		isJSONLDSchema := in.actions.VisibleUnfenced(hasDec, in.flags.jsonLDContext) &&
			in.actions.VisibleUnfenced(hasDec, in.flags.jsonLDSchemaOrg)
		if in.actions.VisibleUnfenced(hasDec, in.flags.hardJavaSorted) || (in.actions.VisibleUnfenced(true, in.flags.javaSerMagic) || in.actions.Unfenced(ragel.TrackBase64, in.flags.javaSerMagic)) ||
			(!isJSONLDSchema && in.actions.Unfenced(ragel.TrackRaw, in.flags.hardFastjsonType) && in.actions.Unfenced(ragel.TrackRaw, in.flags.hardFastjsonPkg)) {
			return true
		}
	}
	if hasB64 && (in.actions.Chain(ragel.TrackBase64, in.ids.cmdShellExec).Unfenced > 0 ||
		in.actions.Chain(ragel.TrackBase64, in.ids.xssScriptOpen).Unfenced > 0 ||
		in.actions.Chain(ragel.TrackBase64, in.ids.sqlUnionCore).Unfenced > 0) {
		return true
	}
	return false
}

func (in *chainInput) placeholder(tr ragel.TrackKind) bool {
	return in.actions.Flag(tr, in.flags.doubleBraceOpen) &&
		in.actions.Slot(tr, in.slots.arithProbeScore) == 0 &&
		!in.actions.Flag(tr, in.flags.unclosedDoubleBrace) &&
		!in.actions.Flag(tr, in.flags.fuzztagBadInside)
}

func (in *chainInput) proseFile() bool {
	flags := in.flags
	if in.stats.HasAnyRawByte(&maskShellDelims5) ||
		in.actions.Flag(ragel.TrackRaw, flags.hasDotDotSlash) ||
		in.actions.Flag(ragel.TrackRaw, flags.encDotOrFileScheme) {
		return false
	}
	return in.actions.Flag(ragel.TrackRaw, flags.cjkSensFileHit) ||
		(in.actions.Flag(ragel.TrackRaw, flags.sensFileAnyHit) && in.stats.HighBytes >= 24)
}

func (in *chainInput) proseSleep() bool {
	flags := in.flags
	return in.stats.Freq['='] == 0 && in.actions.Flag(ragel.TrackRaw, flags.cjkSleepHit)
}
