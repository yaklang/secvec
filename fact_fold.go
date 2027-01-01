package secvec

import (
	"math"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/projector"
)

// One fold belongs to exactly one active binding. The engine commits
// partitions before exposing the field. No consumer can enumerate input
// ranges, start a scan or ask for an interval after column close.
type payloadMultiInfo struct {
	numSegs      int
	winIndex     int
	winSelected  bool
	multiCode    bool
	multiArticle bool
	docCode      bool
	fencedRatio  float32
	sum          segmentSummary
}

type payloadFold struct {
	stats   ragel.StreamStats
	plan    *payloadActions
	profile SensitivityProfile
	detail  *documentProjection
	keep    *payloadCapture

	main             *projector.Projection
	alt              projector.Projection
	column           ragel.ActionColumn
	multi            bool
	detector         bool
	refocus          bool
	delaySketch      bool
	measuredAction   bool
	hasSingleSummary bool
	hasMultiSummary  bool
	pendingSketch    ragel.DeferredSketch12
	single           segmentSeed
	multiInfo        payloadMultiInfo
	window           ragel.WindowRequest
	doc              *documentFold
	result           *PVec2x
	need             projector.Requirement
	onSegment        func(start, end int, vec *PVec2x, act ragel.FlowActions)
}

func (r *payloadFold) bind(plan *payloadActions, profile SensitivityProfile, detail *documentProjection, keep *payloadCapture, out *projector.Projection, detector, delaySketch bool) *payloadFold {
	r.main = out
	r.plan, r.profile, r.detail, r.keep, r.detector, r.delaySketch = plan, profile, detail, keep, detector, delaySketch
	r.pendingSketch = ragel.DeferredSketch12{}
	return r
}

func (r *payloadFold) OpenColumn(h ragel.ActionColumn) bool {
	r.column, r.multi, r.need, r.measuredAction, r.hasSingleSummary, r.hasMultiSummary = h, false, 0, false, false, false
	r.pendingSketch = ragel.DeferredSketch12{}
	// Project directly into the subscriber's destination. An independent
	// spelling must never overwrite the already committed parent.
	dst := r.main
	if h.Alternate {
		dst = &r.alt
	}
	*dst = projector.Projection{Missing: projector.NeedAction}
	r.result = (*PVec2x)(&dst.Vector)
	f, _ := h.Field.FactsPtr()
	a, spelling := h.Parent, h.Spelling
	if f == nil {
		r.need = projector.NeedAction
		return false
	}
	source := &f.Raw
	if h.Field.ActionView() != ragel.RawView {
		source = &f.Derived
	}
	p, profile, detail, keep := r.plan, r.profile, r.detail, r.keep
	if h.Alternate {
		detail, keep = nil, nil
	} else {
		if keep != nil {
			keep.output = PayloadObservation{start: f.RawStart, end: f.RawEnd, spelling: spelling}
			keep.generation++
			keep.active = false
		}
	}
	if source.Bytes == 0 || p == nil {
		r.need = projector.NeedAction
		return false
	}
	parts := a.Partitions()
	if a.Status() != 0 {
		r.need = projector.NeedAction
		return false
	}
	if parts.Status != 0 || parts.Count() == 0 || !source.Surface.Committed {
		r.need = projector.NeedSegment
		return false
	}
	if detail != nil && detail.operators != nil {
		e := detail.operators
		e.source = spelling.Reduced
		if e.source {
			e.state = ragel.Pending
		}
	}
	if parts.Count() > 1 {
		env, ok := a.Envelope()
		if !ok || env.Width != spelling.Width {
			r.need = projector.NeedSegment
			return false
		}
		if r.doc == nil {
			r.doc = new(documentFold)
		}
		r.multi = true
		r.doc.begin(p, parts, env, source.ContainsByte(';'), profile, detail, keep)
		r.doc.onSegment = r.onSegment
		return true
	}
	st, okSt := a.StatisticsPtr()
	if !okSt {
		r.need = projector.NeedAction
		return false
	}
	act := a.Results()
	n := st.BytesTotal
	if n != spelling.Width || a.Status() != 0 || !act.Available(ragel.TrackRaw) || st.HasDecoded && !act.Available(ragel.TrackDecoded) || st.B64Len > 0 && !act.Available(ragel.TrackBase64) {
		r.need = projector.NeedAction
		return false
	}
	if n <= maxPendingScalar && !spelling.Reduced && source.HasTerminal {
		if t := classifyTerminal(source.Terminal); t.admitted {
			if keep != nil {
				keep.output.terminal = t
			}
			v := t.project(false)
			*r.result = v
			if detail != nil {
				detail.out = DocumentReport{ScannedBytes: n, SegmentCount: 1, DominantGenre: "structured"}
				if t.kind == cleanIdent && v[Dim2xSuppressCleanStruct] < .65 {
					detail.out.DominantGenre = "prose"
				}
			}
			if !r.detector && !r.column.Alternate {
				r.single.sum = segmentSummary{
					zeroChainHits:   true,
					dominantChainID: -1,
					needleRelFrom:   -1,
					needleRelTo:     -1,
					trimLen:         st.RawTrim.TrimLen,
					proseSignal:     v[Dim2xSuppressProse],
				}
				r.single.pre = payloadSignals(&v)
				r.hasSingleSummary = true
			}
			return false
		}
	}
	part, _ := parts.At(0)
	if part.Start != 0 || part.End != n {
		r.need = projector.NeedSegment
		return false
	}
	// Zero-effects single-track fast path: when all chains, slots, categories,
	// non-passive flags, derived tracks, witnesses and document scores are
	// provably absent, project all 128 dimensions directly without summary/frame setup.
	if detail == nil && keep == nil && part.Kind == ragel.PartPlain && !part.Enclosed &&
		a.IsZeroEffects(&p.passiveFlags) &&
		st.HighBytes < 12 && st.NullBytes == 0 && st.CommentHits == 0 &&
		st.HexUniEsc == 0 && st.URLEncBytes == 0 && st.HTMLEntCount == 0 && st.EvasionUnicodeHits == 0 &&
		st.RawTrim.LastByte != '#' &&
		act.Register(ragel.TrackRaw, p.regs.regexRuleScore) == 0 &&
		act.Register(ragel.TrackRaw, p.regs.cfgLogScore) == 0 &&
		act.Register(ragel.TrackRaw, p.regs.scriptEnd) == 0 &&
		act.Register(ragel.TrackRaw, p.regs.attributeEnd) == 0 &&
		act.Register(ragel.TrackRaw, p.regs.scalarLaunch) == 0 &&
		act.Register(ragel.TrackRaw, p.regs.scalarProofBehavior) == 0 &&
		act.Register(ragel.TrackRaw, p.regs.scalarNavBehavior) == 0 &&
		act.Register(ragel.TrackRaw, p.regs.morphemeDecision) == 0 &&
		(p.regs.structColdBehavior == 0 || act.Register(ragel.TrackRaw, p.regs.structColdBehavior) == 0) &&
		act.Register(ragel.TrackRaw, p.regs.obfSSRFRisk) == 0 &&
		act.Register(ragel.TrackRaw, p.regs.obfRedirRisk) == 0 &&
		act.Register(ragel.TrackRaw, p.regs.bareOpenRedirScore) == 0 &&
		act.Register(ragel.TrackRaw, p.regs.ctxOpenRedirNoCanaryScore) == 0 &&
		act.Register(ragel.TrackRaw, p.regs.ctxOpenRedirWithCanaryScore) == 0 {
		rawBin := float64(st.Ctrls) / float64(n)
		validUTF8 := st.HighBytes == 0 || st.ValidUTF8
		if !validUTF8 && st.HighBytes > 0 {
			rawBin += float64(st.HighBytes) / float64(n)
		}
		if clamp01(rawBin*2.5) < 0.45 {
			scalars := act.Scalars()
			forms := p.numbers.forms.Project(&scalars, ragel.TrackRaw)
			if forms&morphologyTrailingDotJWT == 0 {
				if zeroWitnessAbsent(n, st, act, &p.flags, &p.classicalAndHexMask, a) {
					if r.detector {
						id := h.Field.Identity()
						if id.Part == plans.FlowHeaderValue && isDroppedTransportHeaderRole(id.Property.Role) {
							return false
						}
					}
					if a.IsTrackOnly() {
						a.RejectTrackOnly()
						r.need = projector.NeedAction
						return false
					}
					h, haveEntropy := a.HistogramEntropy()
					if !haveEntropy {
						h = shannonEntropyMasked(&st.Freq, &st.RawByteMask, n)
					}
					dsk := a.DeferredSketch()
					if projectZeroActionFast(st, h, parts.Unclosed, parts.Imbalance, forms, dsk, r.delaySketch && !r.column.Alternate, r.result) {
						r.pendingSketch = dsk
					}
					if !r.detector && !r.column.Alternate {
						r.single.sum = segmentSummary{
							zeroChainHits:   true,
							dominantChainID: -1,
							needleRelFrom:   -1,
							needleRelTo:     -1,
							trimLen:         st.RawTrim.TrimLen,
							outerJSON:       act.Flag(ragel.TrackRaw, p.flags.morphOuterJSON),
							proseSignal:     r.result[Dim2xSuppressProse],
						}
						r.single.pre = payloadSignals(r.result)
						r.hasSingleSummary = true
					}
					return false
				}
			}
		}
	}
	if a.IsTrackOnly() || a.IsCompactStats() {
		a.RejectTrackOnly()
		r.need = projector.NeedAction
		return false
	}
	r.measuredAction = true
	sp := partSpan(part)
	in := p.inputs(st, act)
	d := segmentPolicy{sp: sp, whole: n, unclosed: parts.Unclosed, imbalance: parts.Imbalance, outer: in.outerJSON(ragel.TrackRaw), focus: true, refocus: r.refocus, detector: r.detector, profile: profile, detail: detail}
	if keep != nil {
		d.retain = &keep.output.segment
	}
	sum, _ := in.summarize(sp, 0, d.outer, a.Coordinates())

	var ok bool
	r.window, ok = p.prepareMeasured(&r.single, a, d, sum, st, act)
	if !ok {
		r.need = projector.NeedAction
		return false
	}
	// Without a child window the committed parent is the final operand.
	// Complete the projection here, retaining no aliases to the action lane.
	if !r.window.Anchor && !r.window.Prefix {
		r.need, r.pendingSketch = p.finishMeasured(&r.single, a, st, act, 0, r.delaySketch && detail == nil && keep == nil && !h.Alternate, r.result)
		if !h.Alternate {
			r.hasSingleSummary = true
		}
		r.notifyOperators(ragel.IntervalFacts{Parent: a})
		return false
	}
	return true
}
func (r *payloadFold) EnterInterval(i int, part ragel.Partition) ragel.IntervalMode {
	return r.doc.enter(i, part)
}

func (r *payloadFold) ObserveInterval(facts ragel.IntervalFacts) ragel.ActionDemand {
	if r.multi {
		return r.doc.observe(facts)
	}
	return ragel.ActionDemand{Window: r.window}
}

func (r *payloadFold) CommitInterval(facts ragel.IntervalFacts) bool {
	if r.multi {
		return r.doc.commit(facts)
	}
	*r.result, r.need = r.plan.finishInterval(&r.single, facts.Parent, facts.Window)
	if !r.column.Alternate {
		r.hasSingleSummary = true
	}
	r.notifyOperators(facts)
	return true
}

func (r *payloadFold) notifyOperators(facts ragel.IntervalFacts) {
	if d := r.detail; d != nil && d.operators != nil && !d.operators.whole && !d.operators.source && !r.column.Alternate {
		n := r.column.Spelling.Width
		if len(d.out.Findings) > 0 {
			f := d.out.Findings[0]
			d.operators.observe(facts.Parent, 0, 0, n, f.ByteStart, f.ByteEnd, facts.Window)
		}
	}
}

func zeroWitnessAbsent(n int, st *ragel.StreamStats, act ragel.ActionFacts, flags *payloadFlagIDs, classicalAndHexMask *[ragel.FlagWords]uint64, a ragel.FlowActions) bool {
	if needsNarrowing(st) {
		wt := observedTerms(a.Literals(ragel.TrackRaw))
		if wt.narrowing(st) {
			return false
		}
		absent := classicalExclusions(act, ragel.TrackRaw, flags)
		return !wt.classical(n, &st.RawTrim, &st.RawByteMask, absent, 0, act, ragel.TrackRaw, flags)
	}
	if n < 6 {
		return true
	}
	m := &st.RawByteMask
	const (
		binCtrl0 = uint64(0xffffffff) &^ (1<<'\t' | 1<<'\n' | 1<<'\r')
		clsMask1 = (uint64(1) << ('c' - 64)) | (uint64(1) << ('l' - 64)) | (uint64(1) << ('s' - 64))
		gmMask1  = (uint64(1) << ('G' - 64)) | (uint64(1) << ('M' - 64))
		rOAt1    = (uint64(1) << ('@' - 64)) | (uint64(1) << ('O' - 64)) | (uint64(1) << ('r' - 64))
		colon0   = (uint64(1) << ':') | (uint64(1) << '0')
	)
	if !act.Intersects(ragel.TrackRaw, classicalAndHexMask) &&
		m[0]&binCtrl0 == 0 && m[1]>>63 == 0 && m[2]|m[3] == 0 &&
		m[0]&(uint64(1)<<'<') == 0 &&
		m[1]&((uint64(1)<<('['-64))|(uint64(1)<<('\\'-64))) == 0 &&
		!(m[0]&(uint64(1)<<'\n') != 0 && st.RawTrim.LeadWS == 0 && (st.RawTrim.FirstByte == 'c' || st.RawTrim.FirstByte == '(' || st.RawTrim.FirstByte == 'i')) &&
		!(m[0]&(uint64(1)<<'.') != 0 && (mayHaveRuntimeFactory(*m, n) || (n <= 1024 && m[1]&clsMask1 == clsMask1))) &&
		!(m[0]&colon0 == colon0 && m[1]&rOAt1 == rOAt1) &&
		!(n >= 28 && (st.RawTrim.TrailWS == 0 && st.RawTrim.LastByte == 'B' && m[1]&gmMask1 == gmMask1 ||
			m[1]&(uint64(1)<<('_'-64)) != 0 && (m[1]|((m[1]&(uint64(0x3ffffff)<<1))<<32))&haltCompilerLettersMask == haltCompilerLettersMask)) {
		return true
	}
	absent := classicalExclusions(act, ragel.TrackRaw, flags)
	wt := observedTerms(a.Literals(ragel.TrackRaw))
	return !wt.classical(n, &st.RawTrim, m, absent, 0, act, ragel.TrackRaw, flags)
}

func projectZeroActionFast(st *ragel.StreamStats, h float64, unclosed bool, imbalance int, forms uint64, dsk ragel.DeferredSketch12, delay bool, v2 *PVec2x) bool {
	n := st.BytesTotal
	m0, m1 := st.RawByteMask[0], st.RawByteMask[1]
	rawText := forms & textShapeMask
	points := 0
	if m0&(uint64(1)<<'.') != 0 {
		points = int(st.Freq['.'])
	}
	sh := projector.Shape{
		Forms:    forms,
		Trimmed:  st.RawTrim.TrimLen,
		Spaces:   st.Spaces,
		Points:   points,
		Prefixed: st.RawTrim.FirstByte|0x20 == 'b',
		Padded:   st.RawTrim.LastByte == '=',
	}
	digits, alphas, uppers, lowers, b64Chars := st.Digits, st.Alphas, st.Uppers, st.Lowers, st.B64Chars
	symbols, distinctSyms := st.Symbols, st.DistinctSyms
	fn := float64(n)
	v2[DimNumericPurity] = sh.NumericPurity(n, digits, symbols, alphas)
	v2[DimAlphaIdentPurity] = sh.AlphaIdentPurity(n, alphas, digits, symbols, st.Spaces)
	v2[DimHashLike] = sh.HashUUIDLike(digits, alphas)
	b64 := sh.B64JWTLike(n, b64Chars, uppers, lowers, digits, st.CaseFlips, 0)
	v2[DimB64JWTLike] = b64
	if b64 >= 0.85 && v2[DimAlphaIdentPurity] > 0.28 {
		v2[DimAlphaIdentPurity] = 0.28
	}
	if n < len(scalarLenLog) {
		v2[DimPayloadLenLog] = scalarLenLog[n]
	} else {
		v2[DimPayloadLenLog] = clampScalar01(math.Log1p(fn) / math.Log1p(4096.0))
	}
	v2[DimShannonEntropy] = clampScalar01(h / 8.0)
	if st.HasWinEntropy && st.MaxWinEntropy > st.MinWinEntropy {
		v2[DimEntropyJump] = clampScalar01((st.MaxWinEntropy - st.MinWinEntropy) / 5.0)
	}
	denomSym := n
	if denomSym > 20 {
		denomSym = 20
	}
	v2[DimSymbolRichness] = clampScalar01(float64(distinctSyms) / float64(denomSym))
	v2[DimSymbolDensity] = clampScalar01(float64(symbols) / fn)
	if st.AlphaAdj > 0 {
		v2[DimCaseFlipRate] = clampScalar01(float64(st.CaseFlips) / float64(st.AlphaAdj) * 1.6)
	}
	if n > 2 {
		runScore := max(float64(st.RepeatAdj)/float64(n-1), 0.75*float64(st.PeriodicAdj)/float64(n-1))
		v2[DimRepeatRunRatio] = clampScalar01(runScore)
		v2[DimTokenSwitchRate] = clampScalar01(float64(st.TokenSwitches) / float64(n-1) * 1.4)
	}
	half := n / 2
	if half >= 4 {
		var l1 float64
		tailN := float64(n - half)
		headN := float64(half)
		for r := 0; r < 6; r++ {
			l1 += math.Abs(float64(st.HeadRoles[r])/headN - float64(st.TailRoles[r])/tailN)
		}
		v2[DimHeadTailDiverge] = clampScalar01(l1 * 0.5)
	}

	if st.RawTrim.TrimLen >= 2 {
		switch {
		case rawText&morphologyStructJSONRich != 0:
			v2[DimStructuredLike] = 0.95
		case rawText&morphologyStructJSONBare != 0:
			v2[DimStructuredLike] = 0.65
		case rawText&morphologyFormKV != 0:
			v2[DimStructuredLike] = 0.92
		case st.RawTrim.TrimLen >= 4 && st.RawTrim.TrimLen <= 96 && rawText&morphologySingleCleanKV != 0:
			v2[DimStructuredLike] = 0.88
		}
		hasAngle := m0&((uint64(1)<<'<')|(uint64(1)<<'>')) != 0
		hasNL := m0&((uint64(1)<<'\n')|(uint64(1)<<'\r')) != 0
		switch {
		case rawText&morphologySchemeStd6 != 0 && st.Spaces == 0:
			v2[DimURIPathLike] = 0.96
		case rawText&morphologyPathLead != 0 && st.Spaces == 0 && !hasAngle:
			v2[DimURIPathLike] = 0.88
		case st.Slashes >= 2 && st.Spaces == 0 && !hasAngle && !hasNL && m1&((uint64(1)<<('{'-64))|(uint64(1)<<('}'-64))) == 0 && st.HighBytes < 18:
			v2[DimURIPathLike] = 0.72
		case st.Backslashes >= 2 && st.Spaces == 0 && !hasNL && st.HighBytes < 18:
			v2[DimURIPathLike] = 0.68
		}
	}
	validUTF8 := st.HighBytes == 0 || st.ValidUTF8
	v2[DimNaturalTextLike] = computeNaturalTextLike(n, validUTF8, st.HighBytes, alphas, st.Vowels, st.Spaces, symbols)
	rawBin := float64(st.Ctrls) / fn
	if !validUTF8 && st.HighBytes > 0 {
		rawBin += float64(st.HighBytes) / fn
	}
	v2[DimBinaryCtrlRatio] = clamp01(rawBin * 2.5)
	totalQuotes := st.QuotesSingle + st.QuotesDouble + st.QuotesTick
	quoteScore := float64(totalQuotes) / math.Max(fn, 8.0) * 2.4
	if unclosed {
		if !(st.QuotesSingle == 1 && st.QuotesDouble == 0 && st.QuotesTick == 0 && st.Spaces >= 2 && forms&morphologyApostropheProse != 0) {
			quoteScore += 0.58
		}
	} else if quoteScore > 0.42 {
		quoteScore = 0.42
	}
	v2[DimQuoteImbalance] = clamp01(quoteScore)
	v2[DimBracketNesting] = clamp01(float64(minInt(st.RawMaxBracketNest, 4))*0.14 + float64(imbalance)*0.28)
	if st.Spaces > 0 {
		v2[DimWeirdWhitespace] = clamp01(float64(st.WeirdSpaces) / float64(st.Spaces))
	}
	v2[DimEscapeDensity] = clamp01(float64(st.Backslashes) / math.Max(fn, 6.0) * 4.0)
	if validUTF8 && v2[DimQuoteImbalance] < 0.48 && v2[DimNaturalTextLike] >= 0.68 && v2[DimSymbolDensity] < 0.14 {
		v2[Dim2xSuppressProse] = 0.94
	}
	if v2[DimQuoteImbalance] < 0.45 && st.QuotesSingle == 0 && st.QuotesTick == 0 &&
		m0&((uint64(1)<<'<')|(uint64(1)<<'>')) == 0 && m1&(uint64(1)<<('|'-64)) == 0 {
		noSpaces := m0&(uint64(1)<<' ') == 0 || st.RawTrim.TrimSpaces == 0
		normIsHTTP := noSpaces && rawText&morphologySchemeHTTP != 0
		normIsCleanPath := st.RawTrim.TrimLen >= 4 && rawText&morphologyCleanPath != 0 && st.Slashes >= 2 && noSpaces
		if (v2[DimURIPathLike] >= 0.85 || normIsHTTP || normIsCleanPath) && rawText&morphologyDoubleSlash == 0 {
			v2[Dim2xSuppressSafeURI] = 0.92
		} else if (m1&(uint64(1)<<('@'-64)) != 0 || m0&(uint64(1)<<':') != 0 || (m0&(uint64(1)<<'-') != 0 && st.Freq['-'] >= 2) || st.Slashes >= 2) &&
			cleanEmailOrTimestamp(st, false, rawText) {
			v2[Dim2xSuppressSafeURI] = 0.95
		}
	}
	if b64 >= 0.85 && st.RawTrim.LastByte != '.' {
		v2[Dim2xSuppressCleanStruct] = 0.95
	} else if v2[DimStructuredLike] >= 0.85 && v2[DimQuoteImbalance] < 0.50 {
		v2[Dim2xSuppressCleanStruct] = 0.90
	}
	if n > 1 {
		projectSyntaxSpectrum(&st.Trans, n-1, nil, v2[TransitionDimStart:SketchDimStart])
	}
	if delay && dsk.Matches(false) {
		if _, skLen, _ := dsk.KeyRef(); skLen > 0 {
			return true
		}
	}
	if !dsk.Write((*[SketchDimCount]float32)(v2[SketchDimStart:]), false) {
		copy(v2[SketchDimStart:SketchDimStart+SketchDimCount], st.RawSketch12[:])
	}
	return false
}

func (r *payloadFold) CloseColumn(state ragel.GrammarStatus) {
	if state != 0 {
		r.need |= projector.NeedBudget
	}
	if r.multi {
		if r.need == 0 {
			*r.result, r.need = r.doc.finish()
			if r.need == 0 && !r.detector && !r.column.Alternate {
				r.multiInfo = payloadMultiInfo{
					numSegs:      r.doc.index + 1,
					winIndex:     r.doc.winIndex,
					winSelected:  r.doc.winSelected,
					multiCode:    r.doc.multiCode,
					multiArticle: r.doc.multiArticle,
					docCode:      r.doc.docCode,
					fencedRatio:  r.doc.rep.FencedAttackRatio,
					sum:          r.doc.winSummary,
				}
				r.hasMultiSummary = true
			}
		}
		r.doc.release()
	}
	h := r.column
	f, role := h.Field.FactsPtr()
	dst := r.main
	if h.Alternate {
		dst = &r.alt
	}
	projector.CommitColumn(dst, f, role, h.Field.Identity(), h.Field.ActionView(), h.Parent.Status(), (*[128]float32)(r.result), r.need)
	r.result = nil
	r.column = ragel.ActionColumn{}
	r.single.policy = segmentPolicy{}
}
