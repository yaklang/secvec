package secvec

import (
	"sync"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

// payloadActions shares the immutable lexical declarations with other
// subscribers. No detector instance, parser workspace or transport view
// is available to the projection.
type payloadActions struct {
	plan    *ragel.FlowActionPlan
	numbers *coordinateIDs
	*embedRulesSpec
	independent             [ragel.FlagWords]uint64
	corroboratedFlags       [ragel.FlagWords]uint64
	passiveFlags            [ragel.FlagWords]uint64
	classicalAndHexMask     [ragel.FlagWords]uint64
	classicalAndHexWordMask uint32
	chains                  int
}

var segmentLanguages = sync.OnceValue(func() *ragel.LanguagePlan {
	return vecplan.ContainerLanguages(byteStringPlan, containerPlan, formContainerPlan)
})

var standaloneActions = sync.OnceValues(func() (*payloadActions, error) {
	return compilePayloadActions(segmentLanguages(), vecplan.DocumentSections())
})

var httpPayloadActions = sync.OnceValues(func() (*payloadActions, error) {
	return compilePayloadActions(segmentLanguages(), vecplan.HTTPDetectorSections())
})

func compilePayloadActions(languages *ragel.LanguagePlan, partitions *ragel.PartitionPlan) (*payloadActions, error) {
	program, ids := declaredPayload()
	a, err := ragel.CompileFlowActions(program, ragel.FlowActionSpec{
		Views:            vecplan.DocumentOutputs(),
		Selection:        vecplan.DocumentSelection(),
		HistogramEntropy: true,
		FilterEOF:        true,
		DeferRawSketch:   true,
		Through:          vecplan.ShortActions(ids.subs.uriRedir, ids.subs.shortShellTail),
		Languages:        languages,
		Partitions:       partitions, Intervals: vecplan.DocumentIntervals(),
		Window:   vecplan.LocalWindow(ids.regs.scriptEnd),
		MaxBytes: 65536, Lookahead: 384, Runs: vecplan.WindowRuns(),
		Options: ragel.StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: summaryDecodeBytes, EnableBase64Peek: true,
			CollectMorphology: true, RoleLUT: &syntaxRoleLUT, EnableWindowEntropy: true, EnableSketch12: true,
			SkipLegacyMaterialize: true, NarrowingText: ghostNarrowText, NarrowingMask: ghostNarrowMask},
	})
	if err != nil {
		return nil, err
	}
	mask := primitiveFlagMask(&ids.flags)
	forms, err := compileFormProjection(&ids.flags)
	if err != nil {
		return nil, err
	}
	numbers := &coordinateIDs{forms: forms, flags: ids.flags, slots: ids.slots, regs: ids.regs, chains: ids.ids, independent: mask}
	var passive [ragel.FlagWords]uint64
	for _, fid := range [...]ragel.FlagID{
		ids.flags.morphApostropheProse, ids.flags.morphStructJSONRich, ids.flags.morphStructJSONBare,
		ids.flags.morphFormKV, ids.flags.morphSingleCleanKV, ids.flags.morphCleanEmail,
		ids.flags.morphCleanTimestamp, ids.flags.uriSchemeHTTP, ids.flags.cleanSingleSlashPath,
		ids.flags.trimPfxDoubleSlash, ids.flags.uriSchemeStd6, ids.flags.uriPathLead,
		ids.flags.morphBoolLit, ids.flags.morphPureInt, ids.flags.morphPureFloat,
		ids.flags.morphPureAlpha, ids.flags.morphCleanIdent, ids.flags.morphStandardUUID,
		ids.flags.morphPureHex, ids.flags.morphTrailingDotJWT, ids.flags.morphJWTBody,
		ids.flags.morphOuterJSON,
		ids.flags.classicalEncoded, ids.flags.classicalAuthority, ids.flags.classicalExpr,
		ids.flags.classicalObject, ids.flags.classicalMarkup,
		ids.flags.encodedLead, ids.flags.encodedEdge, ids.flags.authRiskLead,
		ids.flags.hexMagicLead, ids.flags.tupleLead, ids.flags.xmlFQCN, ids.flags.multipartSpan,
		ids.flags.jwtHeadLead, ids.flags.binHeadLead,
		ids.flags.httpExecutable, ids.flags.redirEndpointCue, ids.flags.schemaExt,
		ids.flags.docSlugCritTarget, ids.flags.nosqlActivePunct, ids.flags.relPathInvalid,
		ids.flags.tripleDotDot, ids.flags.highRiskFile, ids.flags.sensFileAnyHit,
		ids.flags.hardFastjsonPkg, ids.flags.hardSQLConfirm, ids.flags.doubleDash,
		ids.flags.trimPfxHash, ids.flags.mdSOIPipeOrH1, ids.flags.leadingComment,
		ids.flags.xmlCloseTag, ids.flags.htmlDocMarkup,
		ids.flags.urlAuthCue, ids.flags.urlSchemePrefix,
		ids.flags.cleanDangerRedirCandidate, ids.flags.publicDocConfigSlugURL,
		ids.flags.inertXMLDoc, ids.flags.inertHTMLDoc, ids.flags.inertHTMLExact, ids.flags.inertHTMLSplitTail, ids.flags.inertLineDoc,
		ids.flags.closedSearch, ids.flags.recordTextBenign, ids.flags.recordLogBenign, ids.flags.recordLabelBenign, ids.flags.pathSensitiveWire,
		ids.flags.settingNameINI, ids.flags.settingNameConfig, ids.flags.ssTrigSettings,
		ids.flags.inertLinkDec, ids.flags.exactInertLinkDec,
		ids.flags.embeddedFileWord, ids.flags.proseOrSearchURL, ids.flags.docRefSuppressed,
		ids.flags.partFnPrimaryScript, ids.flags.partFnSafeExt,
		ids.flags.ssTrigReqRec, ids.flags.ssTrigUpload, ids.flags.ssTrigJSON,
		ids.flags.ssTrigHPP, ids.flags.ssTrigDest, ids.flags.ssTrigXML, ids.flags.ssTrigSQLCase, ids.flags.ssTrigProve,
		ids.flags.coldWireCue, ids.flags.coldB64PadCue, ids.flags.coldUploadPathCue, ids.flags.coldHPPCue, ids.flags.coldMiscCue,
		ids.flags.uaMozilla5, ids.flags.uaBrowserEngine, ids.flags.uaScannerTool,
		ids.flags.uaAICLIAgent, ids.flags.uaSDKClient,
		ids.flags.bodyChunkZeroTerm, ids.flags.bodyChunkTrailer, ids.flags.bodyMPDisp,
		ids.flags.bodyEmbeddedHTTP, ids.flags.bodyHeaderCand,
		ids.flags.hdrBoundaryDashDash, ids.flags.hdrAdminPrefix,
		ids.flags.morphemeTmplCue, ids.flags.morphemeProtoCue,
		ids.flags.openAPIBad, ids.flags.systemdBad, ids.flags.ieXMLDataIslandID,
		ids.flags.templateOperand, ids.flags.foreignDisplay, ids.flags.leadingMarkup,
		ids.flags.privatePathEtcW2,
	} {
		if w := fid >> 6; int(w) < ragel.FlagWords {
			passive[w] |= uint64(1) << (fid & 63)
		}
	}
	var classicalAndHex [ragel.FlagWords]uint64
	var classicalAndHexWordMask uint32
	for _, fid := range [...]ragel.FlagID{
		ids.flags.classicalEncoded, ids.flags.classicalAuthority, ids.flags.classicalExpr,
		ids.flags.classicalObject, ids.flags.classicalMarkup, ids.flags.hexMagicLead,
	} {
		if w := fid >> 6; int(w) < ragel.FlagWords {
			classicalAndHex[w] |= uint64(1) << (fid & 63)
			classicalAndHexWordMask |= uint32(1) << w
		}
	}
	return &payloadActions{a, numbers, ids, mask, corroboratedFlagMask(&ids.flags), passive, classicalAndHex, classicalAndHexWordMask, program.NumChains()}, nil
}

type segmentPolicy struct {
	retain                                           *coordinateFacts
	detail                                           *documentProjection
	sp                                               SegmentSpan
	whole, imbalance                                 int
	unclosed, outer, focus, refocus, reuse, detector bool
	profile                                          SensitivityProfile
}

func partSpan(p ragel.Partition) SegmentSpan {
	return SegmentSpan{Start: p.Start, End: p.End, Kind: SegmentKind(p.Kind), StartsFence: p.Enclosed}
}
func (p *payloadActions) inputs(st *ragel.StreamStats, act ragel.ActionFacts) chainInput {
	return chainInput{genreInput{st, act, &p.flags, &p.slots}, &p.ids, &p.regs, p.chains}
}

// A segmentSeed is the complete parent contribution before window
// selection. No parser, source interval or borrowed action is kept in it.
type segmentSeed struct {
	policy    segmentPolicy
	sum       segmentSummary
	pre       payloadCues
	cv        canonicalView
	sketchTmp [SketchDimCount]float32
	frame     frameInputs
	columns   operatorColumns
}

// Isolated intervals and representative prefixes never request subwindows.
func (p *payloadActions) vector(a ragel.FlowActions, d segmentPolicy, sum segmentSummary) (PVec2x, projector.Requirement) {
	var seed segmentSeed
	if _, ok := p.prepareInterval(&seed, a, d, sum); !ok {
		return PVec2x{}, projector.NeedAction
	}
	return p.finishInterval(&seed, a, ragel.LocalWindow{})
}

func (p *payloadActions) prepareInterval(s *segmentSeed, a ragel.FlowActions, d segmentPolicy, sum segmentSummary) (ragel.WindowRequest, bool) {
	st, ok := a.StatisticsPtr()
	if !ok {
		v := a.Statistics()
		st = &v
	}
	return p.prepareMeasured(s, a, d, sum, st, a.Results())
}

// prepareMeasured never retains stats or the borrowed action cells.
func (p *payloadActions) prepareMeasured(s *segmentSeed, a ragel.FlowActions, d segmentPolicy, sum segmentSummary, st *ragel.StreamStats, act ragel.ActionFacts) (ragel.WindowRequest, bool) {
	n := st.BytesTotal
	if n == 0 || n != d.sp.End-d.sp.Start || a.Status() != 0 || !act.Available(ragel.TrackRaw) || st.HasDecoded && !act.Available(ragel.TrackDecoded) || st.B64Len > 0 && !act.Available(ragel.TrackBase64) {
		return ragel.WindowRequest{}, false
	}
	in := p.inputs(st, act)
	s.policy = d
	s.cv = canonicalView{}
	if !d.reuse {
		s.cv.syncFromStats(st)
	}
	q := vectorFrame{frameInputs: frameInputs{profile: d.profile, whole: d.whole, segment: n, width: n, unclosed: d.unclosed, imbalance: d.imbalance}}
	q.prepare(&in, &s.cv, d.sp, &sum, d.outer, d.reuse, &s.columns)
	s.sum, s.frame = sum, q.frameInputs
	if d.focus && (!d.detector || d.refocus) && q.allowsFocus() {
		gate := vecplan.FocusWindow()
		repeated, known := a.Repetition()
		end := int(act.Register(ragel.TrackRaw, p.regs.scriptEnd))
		element := end > 0 && end < n && n <= defaultTargetSegmentBytes && !sum.inCodeFence && !st.HasFences
		needle := sum.unfencedAtkScore >= .72 && sum.needleRelFrom >= 0 && sum.needleRelTo > sum.needleRelFrom && (n >= gate.FullWidth || n >= gate.MinWidth && (repeated || !known))

		if element || needle {
			return ragel.WindowRequest{Prefix: element, Anchor: needle, Start: int(sum.needleRelFrom), End: int(sum.needleRelTo)}, true
		}
	}
	return ragel.WindowRequest{}, true
}

// Projection sees only committed facts. A selected local view replaces
// primitive measurements, never the parent distribution or chain scores.
func (p *payloadActions) finishInterval(s *segmentSeed, a ragel.FlowActions, view ragel.LocalWindow) (PVec2x, projector.Requirement) {
	if view.Status == 0 && view.Selected {
		a = view.Actions
	}
	st, ok := a.StatisticsPtr()
	if !ok {
		v := a.Statistics()
		st = &v
	}
	var v PVec2x
	need, _ := p.finishMeasured(s, a, st, a.Results(), view.Status, false, &v)
	return v, need
}

// finishMeasured uses the parent statistics unless a distinct local
// window was committed. Neither the raw spelling nor a decoder is needed.
func (p *payloadActions) finishMeasured(s *segmentSeed, a ragel.FlowActions, st *ragel.StreamStats, act ragel.ActionFacts, status ragel.GrammarStatus, delaySketch bool, v *PVec2x) (projector.Requirement, ragel.DeferredSketch12) {
	var need projector.Requirement
	q := vectorFrame{frameInputs: s.frame, scores: &zeroEmbedChainScores, pairs: &zeroEmbedBigram}
	if !q.zeroChains {
		q.scores, q.pairs = &s.columns.scores, &s.columns.pairs
	}
	d, sum := s.policy, s.sum
	if status != 0 {
		need |= projector.NeedFocus
	}
	n := st.BytesTotal
	q.width = n
	raw := a.Literals(ragel.TrackRaw)
	dsk := a.DeferredSketch()
	pi := primitiveInput{forms: p.numbers.forms, stats: st, cv: &s.cv, flags: &p.flags, regs: &p.regs, ids: &p.ids, independent: &p.independent, actions: act.Scalars(), docTerms: documentOperandsFrom(raw), deferred: dsk, sketchDst: &s.sketchTmp, delaySketch: delaySketch}
	if d.retain != nil {
		d.retain.capture(&q, &pi, &sum, p.numbers, d.focus)
		if dsk.Matches(false) {
			dsk.Write(&d.retain.stats.RawSketch12, false)
		}
	}
	h, haveEntropy := a.HistogramEntropy()
	if !haveEntropy {
		h = shannonEntropyMasked(&st.Freq, &st.RawByteMask, n)
	}
	if !q.coordinates(&pi, &p.slots, h, &sum, v, nil) {
		if q.wantsWitness(&sum) {
			w := segmentWitness{ready: true, decodedReady: true}
			rawTerms := witnessTerms{source: raw, bits: pi.docTerms.terms, bound: pi.docTerms.available}
			if rawTerms.narrowing(st) {
				if st.Narrowing.Count > 0 && !st.Narrowing.HasText {
					need |= projector.NeedNarrowing
				}
				w.ghost, w.ghostOK = evaluateGhostNarrowing(st.Narrowing, false, true)
			}
			// Only run classical/container languageCursor checks when no strong
			// primitive fired yet, or when a classical/container/JWT/XXE/SSRF/SSTI
			// primitive or witness cue is present. Keeps 100% witness recall while
			// skipping languageCursor on strong SQLi/XSS/CMDi/PathTraversal fields.
			strong := hasStrongPrimitive(v)
			needMeta := v[DimPrimDeserMagic] > 0 || v[Dim2xSubAuthJWTTamper] > 0 || v[Dim2xEvasionPackerObfusc] > 0 ||
				v[DimPrimXXEEntity] > 0 || v[DimPrimSSRFNetScheme] > 0 || v[DimPrimTemplateExpr] > 0 ||
				act.Flag(ragel.TrackRaw, p.flags.classicalObject) || act.Flag(ragel.TrackRaw, p.flags.classicalEncoded) ||
				act.Flag(ragel.TrackRaw, p.flags.classicalAuthority) || act.Flag(ragel.TrackRaw, p.flags.classicalMarkup) ||
				act.Flag(ragel.TrackRaw, p.flags.jwtHeadLead)
			if (!strong || needMeta) && rawTerms.vectorWitness(n, &st.RawTrim, &st.RawByteMask, st.URLEncBytes, act, ragel.TrackRaw, &p.flags, a, &w) {
				need |= projector.NeedPrimary
			}
			if st.HasDecoded && st.NormLen > 0 && !equivalentCaseFold(st, n) && (!strong || needMeta) && !w.rawOK && observedTerms(a.Literals(ragel.TrackDecoded)).vectorWitness(st.NormLen, &st.NormTrim, &st.NormByteMask, st.URLEncBytes, act, ragel.TrackDecoded, &p.flags, a, &w) {
				need |= projector.NeedNormalized
			}
			if d.retain != nil {
				d.retain.witness = w
			}
			q.consumeWitness(&w, v, &sum, st)
		}
		populateWireGateSummary(a, st, &sum)
		doc := q.documentScores(&pi, &sum, v)
		if d.retain != nil {
			d.retain.document = doc
		}
		q.finish(&pi, &p.slots, doc, &sum, v, nil)
	}
	if !d.detector {
		s.pre = payloadSignals(v)
	}
	if d.focus {
		minJS, source := v[Dim2xSuppressMinifiedJS], v[Dim2xSuppressSourceCode]
		eff, genre := finalizeSingleSegmentGenre(v, &sum, d.profile)
		if d.detail != nil {
			d.detail.single(v, &sum, d.whole, operatorHits(act), minJS, source, eff, genre)
		}
	}
	s.sum = sum
	if pi.sketchDeferred {
		return need, dsk
	}
	return need, ragel.DeferredSketch12{}
}

// documentScores combines committed registers. Neither ranking nor a
// delayed projection can request a new classification of the field.
func (q *vectorFrame) documentScores(in *primitiveInput, sum *segmentSummary, v *PVec2x) documentScores {
	st, cv, act := in.stats, in.cv, in.actions
	n := st.BytesTotal
	var doc documentScores
	if q.wantsDocument(sum) {
		score := func(t ragel.TrackKind, key ragel.RegID) float32 { return float32(act.Register(t, key)) * .01 }
		if st.Freq[0] == 0 && n >= 4 {
			doc.regex = score(ragel.TrackRaw, in.regs.regexRuleScore)
		}
		if doc.regex == 0 && q.decoded && cv.urlEncBytes >= 3 && st.NormLen >= 4 {
			doc.regex = score(ragel.TrackDecoded, in.regs.regexRuleScore)
		}
		if doc.regex < .8 && q.mayUseConfig(in.ids, v) {
			if q.act.cleanSystemd {
				doc.log = .94
			} else {
				if st.Freq[0] == 0 && n >= 24 {
					doc.log = score(ragel.TrackRaw, in.regs.cfgLogScore)
				}
				if doc.log == 0 && q.decoded && cv.urlEncBytes >= 3 && st.NormLen >= 24 {
					doc.log = score(ragel.TrackDecoded, in.regs.cfgLogScore)
				}
			}
		}
	}

	return doc
}
