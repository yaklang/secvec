package secvec

import (
	"math"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

// Each input interval can expire immediately after its consumers return.
// The four alternatives are the two coherence and two prose outcomes.
// Their winners are reduced in encounter order, including exact ties.
type intervalVector struct {
	v    PVec2x
	need projector.Requirement
}
type intervalWinner struct {
	intervalVector
	score, depth float32
	selected     bool
	winIdx       int
	sum          segmentSummary
}

func (p *payloadActions) isolated(a ragel.FlowActions, outer bool, retain *coordinateFacts) intervalVector {
	st, ok := a.StatisticsPtr()
	if !ok {
		s := a.Statistics()
		st = &s
	}
	sp := SegmentSpan{End: st.BytesTotal}
	sum, _ := p.inputs(st, a.Results()).summarize(sp, 0, outer, a.Coordinates())
	v, need := p.vector(a, segmentPolicy{retain: retain, sp: sp, whole: sp.End, profile: SensitivityStrict, unclosed: true, imbalance: 1, outer: outer}, sum)
	return intervalVector{v, need}
}

// The primary can prefer a stronger full interval. Secondary findings keep
// the local spelling. Materialize each requested projection at most once.
func (p *payloadActions) standout(a ragel.FlowActions, w ragel.LocalWindow, ev *segmentSummary, outer, primary, secondary bool, retain *coordinateFacts) (main, other intervalVector) {
	n := ev.span.End - ev.span.Start
	if !ev.inCodeFence && ev.needleRelFrom >= 0 && ev.needleRelTo > ev.needleRelFrom && (primary && n > 64 || secondary && n > 200) {

		if w.Status != 0 {
			main.need = projector.NeedFocus
			return main, main
		}
		if w.Selected {
			main = p.isolated(w.Actions, outer, retain)
			other = main
			wholePrimary := primary && main.need == 0 && maxVecPrimitive(&main.v) < .25
			wholeSecondary := secondary && n <= 200
			if wholePrimary || wholeSecondary {
				var ref *coordinateFacts
				if wholePrimary {
					ref = retain
				}
				whole := p.isolated(a, outer, ref)
				if wholePrimary {
					main = whole
				}
				if wholeSecondary {
					other = whole
				}
			}
			return main, other
		}
	}
	main = p.isolated(a, outer, retain)
	return main, main
}

func (p *payloadActions) representative(facts ragel.IntervalFacts, d segmentPolicy, ev segmentSummary, dense bool) intervalVector {
	a := facts.Parent
	d.reuse = reuseRepresentative(&ev)
	d.sp = ev.span
	if dense || d.reuse {
		if dense {
			a = facts.Short
		} else {
			a = facts.Long
		}

		if a.Status() != 0 {
			return intervalVector{need: projector.NeedFocus}
		}
		if st, ok := a.StatisticsPtr(); ok {
			d.sp.End = d.sp.Start + st.BytesTotal
		} else {
			d.sp.End = d.sp.Start + a.Statistics().BytesTotal
		}
	}
	if !d.reuse {
		st, ok := a.StatisticsPtr()
		if !ok {
			s := a.Statistics()
			st = &s
		}
		ev, _ = p.inputs(st, a.Results()).summarize(d.sp, 0, d.outer, a.Coordinates())
	}
	v, need := p.vector(a, d, ev)
	return intervalVector{v, need}
}

// Until document close there are four possible outcomes for the article
// and code-coherence gates. Scores and rankings use the same branch.
func sectionScore(ev *segmentSummary, profile SensitivityProfile, k int) float32 {
	eff := ev.unfencedAtkScore
	if profile == SensitivityStrict {
		eff = ev.strictAtkScore
	} else if ev.inCodeFence {
		if profile == SensitivityCodeAndDocSafe {
			return 0
		}
		if k&1 != 0 {
			eff *= .10
		} else {
			eff = ev.strictAtkScore
		}
	}
	if k&2 != 0 && profile != SensitivityStrict && !ev.hardExploit && ev.packerSignal < .45 && ev.webshellInSignal < .55 {
		eff *= .15
	}

	return eff
}

func reuseRepresentative(ev *segmentSummary) bool {
	return ev.strictAtkScore == 0 && !ev.hasEnc && ev.packerSignal == 0 && ev.protoFmtSignal == 0
}

type intervalBid struct {
	scores        [4]float32
	winners, keep uint8
}

// Rank all four final context combinations before the next view can
// expire. Only a changed winner or a retained finding needs a projection.
func (z *documentFold) bid(ev *segmentSummary) ragel.WindowRequest {
	best, detail, profile := &z.best, z.detail, z.profile
	var scores [4]float32
	var winners uint8
	for k := range best {
		eff := sectionScore(ev, profile, k)
		scores[k] = eff
		prev := &best[k]
		if eff < .48 || eff < prev.score || eff == prev.score && ev.maxChainDepth <= prev.depth {
			continue
		}
		*prev = intervalWinner{score: eff, depth: ev.maxChainDepth, winIdx: z.index, sum: *ev}
		if k&2 == 0 || profile == SensitivityStrict || ev.hardExploit {
			winners |= 1 << k
		}
	}
	var keep uint8
	if detail != nil {
		keep = detail.admit(scores, ev.maxChainDepth)
	}

	z.selection = intervalBid{scores, winners, keep}
	n := ev.span.End - ev.span.Start
	if !ev.inCodeFence && ev.needleRelFrom >= 0 && ev.needleRelTo > ev.needleRelFrom && (winners != 0 && n > 64 || keep != 0 && n > 200) {
		return ragel.WindowRequest{Anchor: true, Independent: true, Start: int(ev.needleRelFrom), End: int(ev.needleRelTo)}
	}
	return ragel.WindowRequest{}
}

func (z *documentFold) record(facts ragel.IntervalFacts) {
	b := z.selection
	winners, keep, scores := b.winners, b.keep, b.scores
	saved, best, ev := z.saved, &z.best, &z.candidate
	if winners|keep == 0 {
		return
	}
	var retain *coordinateFacts
	if saved != nil {
		retain = &saved.current
	}
	main, other := z.plan.standout(facts.Parent, facts.Window, ev, z.outerDocJSON, winners != 0, keep != 0, retain)
	for k := range best {
		if winners&(1<<k) != 0 {
			best[k].selected = true
			best[k].intervalVector = main
			if saved != nil {
				saved.best[k] = saved.current
			}
		}
	}
	if keep != 0 {
		z.detail.record(facts.Parent, facts.Window, ev, z.index, scores, keep, other)
	}
}

func sectionSubstantial(st *ragel.StreamStats) bool {
	n := st.BytesTotal
	for i := 0; i <= 32; i++ {
		n -= int(st.Freq[i])
	}
	return n >= 40
}

// A document retains a bounded number of competing summaries. The
// parser owns ordinal advancement, selection boundaries and all bytes.
type documentFold struct {
	plan    *payloadActions
	env     ragel.PartitionEnvelope
	detail  *documentProjection
	keep    *payloadCapture
	profile SensitivityProfile
	saved   *documentCandidates

	numSegs                int
	outerDocJSON, lexClean bool
	d                      segmentPolicy
	rep                    DocumentReport
	limit                  int

	typical, compact           intervalVector
	best                       [4]intervalWinner
	first                      [2]float32
	haveTypical, anySpanFenced bool
	strictScore                float32
	curCtx                     ragel.ContextFlag

	jsSegHits, srcSegHits, docSegHits, nonTrivialSegs, codeSegs int
	jsSum, jsSqSum                                              float64
	maxPacker, maxWebshellIn                                    float32
	totalUnfencedProseBytes                                     int
	fencedAtkMass, totalAtkMass                                 float64

	evaluatedSegs, denseSegCount, totalUnfencedOpHits          int
	confidentAtkSegs, encFloodSegs                             int
	encFloodDetected, floodActive, floodPrimed, denseAtkActive bool
	floodCharMask, encFloodCharMask, denseAtkCharMask          [4]uint64
	floodEval, encFloodEval, denseAtkEval                      segmentSummary

	index                 int
	span                  SegmentSpan
	fenced, inFenceBefore bool
	initial               ragel.ContextFlag
	represent             bool
	reference, candidate  segmentSummary
	selection             intervalBid
	need                  projector.Requirement

	winSummary   segmentSummary
	winIndex     int
	winSelected  bool
	multiCode    bool
	multiArticle bool
	docCode      bool
	onSegment    func(start, end int, vec *PVec2x, act ragel.FlowActions)
}

func (z *documentFold) begin(p *payloadActions, parts ragel.PartitionFacts, env ragel.PartitionEnvelope, semi bool, profile SensitivityProfile, detail *documentProjection, keep *payloadCapture) {
	*z = documentFold{plan: p, env: env, profile: profile, detail: detail, keep: keep}
	if z.keep != nil {
		if z.keep.candidates == nil {
			z.keep.candidates = new(documentCandidates)
		}
		z.saved = z.keep.candidates
	}
	z.numSegs = parts.Count()
	z.outerDocJSON = vecplan.OuterObject(z.env, semi)

	z.d = segmentPolicy{whole: z.env.Width, profile: z.profile, unclosed: parts.Unclosed, imbalance: parts.Imbalance, outer: z.outerDocJSON}
	z.lexClean = !parts.Unclosed && parts.Imbalance <= 3
	z.rep = DocumentReport{SegmentCount: z.numSegs}
	z.limit = DefaultTopNFindings
	if z.detail != nil {
		z.limit = z.detail.limit
	}
	for i := 0; i < z.numSegs; i++ {
		sp, _ := parts.At(i)
		if sp.Enclosed || sp.Kind == ragel.PartRun || sp.Kind == ragel.PartBlock {
			z.anySpanFenced = true
			break
		}
	}

}
func (z *documentFold) release() {
	z.saved, z.keep, z.detail, z.d.retain = nil, nil, nil, nil
}

func (z *documentFold) enter(i int, part ragel.Partition) ragel.IntervalMode {
	sp := partSpan(part)
	z.evaluatedSegs = i + 1
	z.rep.ScannedBytes = sp.End
	z.fenced = sp.StartsFence || part.Kind == ragel.PartRun || part.Kind == ragel.PartBlock
	z.inFenceBefore = sp.StartsFence || z.curCtx&ragel.CtxCodeFenceMask != 0
	init := z.curCtx
	if !z.fenced {
		init = 0
	}

	z.index, z.span, z.initial = i, sp, init
	return ragel.IntervalMode{Context: init, Constrained: z.encFloodSegs >= 2 && i+1 < z.numSegs}
}

func (z *documentFold) observe(facts ragel.IntervalFacts) ragel.ActionDemand {
	seg := facts.Parent
	p, i, sp, init := z.plan, z.index, z.span, z.initial
	n := sp.End - sp.Start
	st, okSt := seg.StatisticsPtr()
	act := seg.Results()
	if !okSt || st.BytesTotal != n || !act.Available(ragel.TrackRaw) {
		z.need = projector.NeedAction
		return ragel.ActionDemand{}
	}
	cm := st.RawByteMask
	foldPreScanMask(&cm)
	nonTrivial := sectionSubstantial(st)
	var ev segmentSummary
	switch {
	case !z.inFenceBefore && z.floodActive && z.denseSegCount >= 2 && i+1 < z.numSegs && isByteMaskSubset(cm, z.floodCharMask):
		ev = z.floodEval
		ev.span = sp
		z.rep.TopNTruncated = true
		z.denseSegCount++
		z.totalUnfencedOpHits += 24
	case !z.inFenceBefore && z.denseAtkActive && i+1 < z.numSegs && isByteMaskSubset(cm, z.denseAtkCharMask):
		ev = z.denseAtkEval
		ev.span = sp
		z.rep.TopNTruncated = true
		z.denseSegCount++
		z.totalUnfencedOpHits += 24
	case !z.inFenceBefore && z.encFloodDetected && z.encFloodSegs >= 2 && i+1 < z.numSegs && isByteMaskSubset(cm, z.encFloodCharMask):
		ev = z.encFloodEval
		ev.span = sp
		z.rep.TopNTruncated = true
		z.encFloodSegs++
	default:
		var segOpHits int
		view, offset := seg, 0
		if !z.inFenceBefore && z.floodActive && z.denseSegCount >= 2 && i+1 == z.numSegs && isByteMaskSubset(cm, z.floodCharMask) {
			if facts.Tail.Status() != 0 {
				return ragel.ActionDemand{Cuts: ragel.ShortTail}
			}
			z.rep.TopNTruncated = true
			view, offset = facts.Tail, facts.Offset
			if st2, ok2 := view.StatisticsPtr(); ok2 {
				st = st2
			} else {
				s2 := view.Statistics()
				st = &s2
			}
			act = view.Results()
		}
		m := st.BytesTotal
		ev, segOpHits = p.inputs(st, act).summarize(sp, init, z.outerDocJSON, view.Coordinates())
		if offset > 0 && ev.needleRelFrom >= 0 {
			ev.needleRelFrom += int32(offset)
			ev.needleRelTo += int32(offset)
		}
		fl := &p.flags
		tr := ragel.TrackRaw
		if ev.needleFromDecoded && st.HasDecoded && act.Available(ragel.TrackDecoded) {
			tr = ragel.TrackDecoded
		}
		ev.docSensitive = act.Flag(tr, fl.highRiskFile) || act.Flag(tr, fl.sensFileAnyHit) || act.Flag(tr, fl.maskedSystemPath)
		ev.docReference = !ev.inCodeFence && !ev.needleFromDecoded && act.Flag(ragel.TrackRaw, fl.docRefSuppressed)
		if !ev.docSensitive && ev.docReference && ev.dominantChainID >= 0 {
			ev.unfencedAtkScore = 0
			ev.strictAtkScore = 0
		}
		segHasFence := act.FenceTransitions(ragel.TrackRaw) > 0
		endCtx := view.FinalContext()
		hasFence := init&ragel.CtxCodeFenceMask != 0 || z.fenced || segHasFence
		segIsDense := !hasFence && (segOpHits >= 20 && m >= 1280 || segOpHits >= 14 && m >= 640 && segOpHits*64 >= m)
		segIsEncFlood := seg.ReducedLimit() || m >= 1024 && (st.URLEncBytes*3 >= m || st.HexUniEsc >= 32 || st.HTMLEntCount >= 32)
		if segHasFence {
			z.anySpanFenced = true
		}
		ev.inCodeFence = sp.StartsFence || sp.Kind == SegKindMarkdownFence || sp.Kind == SegKindHTMLCodeBlock
		if ev.inCodeFence {
			z.curCtx = endCtx
		} else {
			z.curCtx = 0
		}

		if !ev.inCodeFence {
			z.totalUnfencedOpHits += segOpHits
			if segIsDense {
				z.denseSegCount++
				if n >= 5120 {
					z.denseSegCount++
				}
			}
		}
		if segIsEncFlood && ev.strictAtkScore < 0.48 {
			z.encFloodSegs++
			z.encFloodEval = ev
			encCM := cm
			for w := 0; w < 4; w++ {
				z.encFloodCharMask[w] |= encCM[w]
			}
			if z.encFloodSegs >= 2 {
				z.encFloodDetected = true
			}
		}
		if !z.denseAtkActive && segIsDense && !ev.hasEnc && !ev.inCodeFence && !segHasFence &&
			ev.unfencedAtkScore >= 0.80 {
			z.denseAtkActive = true
			z.denseAtkCharMask = cm
			z.denseAtkEval = ev
		}
		if !z.floodActive && segIsDense && !ev.hasEnc && !ev.inCodeFence && !segHasFence &&
			ev.unfencedAtkScore < 0.48 {
			if segOpHits >= 12 || ev.maxChainDepth <= 0.50 || z.floodPrimed {
				z.floodActive = true
				z.floodCharMask = cm
				z.floodEval = ev
			} else {
				z.floodPrimed = true
			}
		}
	}

	if !ev.inCodeFence && (ev.minJSSignal >= 0.45 || ev.sourceCodeSignal >= 0.45) {
		z.codeSegs++
	}
	if nonTrivial {
		z.nonTrivialSegs++
		if !ev.inCodeFence {
			jsVal := float64(ev.minJSSignal)
			z.jsSum += jsVal
			z.jsSqSum += jsVal * jsVal
			if ev.minJSSignal >= 0.45 {
				z.jsSegHits++
			}
			if ev.sourceCodeSignal >= 0.45 {
				z.srcSegHits++
			}
		}
		if ev.docArticleSignal >= 0.40 || ev.inCodeFence {
			z.docSegHits++
		}
	}
	if ev.packerSignal > z.maxPacker {
		z.maxPacker = ev.packerSignal
	}
	if ev.webshellInSignal > z.maxWebshellIn {
		z.maxWebshellIn = ev.webshellInSignal
	}
	if !ev.inCodeFence {
		z.totalUnfencedProseBytes += ev.unfencedProseByte
	}
	if ev.inCodeFence && ev.strictAtkScore >= 0.45 {
		z.fencedAtkMass += float64(ev.strictAtkScore)
		z.totalAtkMass += float64(ev.strictAtkScore)
	} else if !ev.inCodeFence && ev.unfencedAtkScore >= 0.45 {
		z.totalAtkMass += float64(ev.unfencedAtkScore)
	}

	if i < 2 {
		z.first[i] = ev.minJSSignal
	}
	strictRepresentative := z.profile == SensitivityStrict && ev.strictAtkScore >= .48 && ev.strictAtkScore > z.strictScore
	if strictRepresentative {
		z.strictScore = ev.strictAtkScore
	}

	var request ragel.ActionDemand
	z.represent = i == 0 || strictRepresentative || (!z.haveTypical && !ev.inCodeFence && ev.trimLen >= 48)
	if z.represent {
		z.haveTypical = strictRepresentative || !ev.inCodeFence && ev.trimLen >= 48
		z.reference = ev
		if reuseRepresentative(&ev) {
			request.Cuts |= ragel.LongPrefix
		}
		if n > 512 {
			request.Cuts |= ragel.ShortPrefix
		}
	}
	// A reused density estimate cannot carry an anchor past this interval.
	if int(ev.needleRelTo) > n || int(ev.needleRelFrom) >= n {
		ev.needleRelFrom, ev.needleRelTo = -1, -1
	}

	z.candidate = ev
	request.Window = z.bid(&z.candidate)
	return request
}

func (z *documentFold) commit(facts ragel.IntervalFacts) bool {
	if z.need != 0 {
		return false
	}
	n, i := z.span.End-z.span.Start, z.index
	if z.represent {
		if z.saved != nil {
			z.d.retain = &z.saved.typical
		}
		z.typical = z.plan.representative(facts, z.d, z.reference, false)
		z.compact = z.typical
		if n > 512 {
			if z.saved != nil {
				z.d.retain = &z.saved.compact
			}
			z.compact = z.plan.representative(facts, z.d, z.reference, true)
		} else if z.saved != nil {
			z.saved.compact = z.saved.typical
		}
	}

	z.record(facts)
	if z.onSegment != nil {
		segVec := z.plan.isolated(facts.Parent, z.outerDocJSON, nil).v
		z.onSegment(z.span.Start, z.span.End, &segVec, facts.Parent)
	}
	ev := &z.candidate
	// Early termination is final once the retained findings have saturated.
	if !ev.inCodeFence && ev.unfencedAtkScore >= 0.80 &&
		(ev.hardExploit || (!z.anySpanFenced && z.jsSegHits == 0 && z.srcSegHits == 0 && z.docSegHits == 0 &&
			ev.minJSSignal < 0.35 && ev.sourceCodeSignal < 0.35)) {
		z.confidentAtkSegs++
		if !z.anySpanFenced && z.confidentAtkSegs >= z.limit && z.denseSegCount >= 2 {
			z.rep.HighDensityBomb = true
			if i+1 < z.numSegs {
				z.rep.TopNTruncated = true
			}
			return false
		}
	}

	return true
}

func (z *documentFold) finish() (PVec2x, projector.Requirement) {
	if z.need != 0 {
		return PVec2x{}, z.need
	}
	denomSeg := float64(maxInt(z.nonTrivialSegs, 1))
	if !z.outerDocJSON && z.env.Starts == 0 && z.maxPacker < 0.50 && z.maxWebshellIn < 0.50 {
		jsMean := z.jsSum / denomSeg
		jsVar := (z.jsSqSum / denomSeg) - jsMean*jsMean
		if jsVar < 0 {
			jsVar = 0
		}
		cv := 0.0
		if jsMean > 0.05 {
			cv = math.Sqrt(jsVar) / jsMean
		}
		stability := math.Max(0.42, 1.0-0.28*cv)
		jsCov := float64(z.jsSegHits) / denomSeg
		hasOpeningJSModuleHdr := !z.anySpanFenced && z.evaluatedSegs >= 2 && z.jsSegHits >= 2 &&
			(z.docSegHits == 0 || float64(z.docSegHits) <= float64(z.jsSegHits)*0.5) &&
			(z.first[0] >= 0.48 || z.first[1] >= 0.48) &&
			(float64(z.totalUnfencedProseBytes) < float64(maxInt(z.rep.ScannedBytes, 1))*0.35 || z.evaluatedSegs >= 8)
		if jsCov >= 0.15 || jsMean >= 0.18 || hasOpeningJSModuleHdr {
			z.rep.MinifiedJSCoherence = clamp01((0.60*jsCov + 0.62*jsMean) * stability)
			if ((z.jsSegHits >= 1 && z.docSegHits == 0 && z.totalUnfencedProseBytes == 0) || hasOpeningJSModuleHdr) && z.rep.MinifiedJSCoherence < 0.52 {
				z.rep.MinifiedJSCoherence = 0.52
			}
		}
		srcCov := float64(z.srcSegHits) / denomSeg
		if srcCov >= 0.24 || (z.srcSegHits >= 1 && z.docSegHits == 0 && z.totalUnfencedProseBytes == 0) {
			z.rep.SourceCodeCoherence = clamp01(0.46 + 0.72*srcCov)
		}
	}

	if z.totalAtkMass > 0 {
		z.rep.FencedAttackRatio = clamp01(z.fencedAtkMass / z.totalAtkMass)
	}

	// 2. Compute Effective Segment Attack Scores, OperatorDensity, HighDensityBomb & Outlier Contrast
	isCoherentCodeOrJS := z.rep.MinifiedJSCoherence >= 0.45 || z.rep.SourceCodeCoherence >= 0.45
	authenticArticle := z.totalUnfencedProseBytes >= 140 && (z.docSegHits >= 2 || (z.evaluatedSegs >= 2 && z.docSegHits >= 1))

	scannedKB := float64(maxInt(z.rep.ScannedBytes, 256)) / 1024.0
	opsPerKB := float64(z.totalUnfencedOpHits) / scannedKB
	z.rep.OperatorDensity = clamp01(opsPerKB / 24.0)
	if z.encFloodDetected || z.denseSegCount >= 3 ||
		(z.rep.ScannedBytes >= 4096 && z.totalUnfencedOpHits >= 64 && opsPerKB >= 14.0) {
		z.rep.HighDensityBomb = true
	}

	idx := 0
	if authenticArticle {
		idx |= 1
	}
	if isCoherentCodeOrJS {
		idx |= 2
	}
	z.multiCode = isCoherentCodeOrJS
	z.multiArticle = authenticArticle
	z.docCode = isCoherentCodeOrJS || (z.evaluatedSegs > 0 && float64(z.codeSegs) >= 0.18*float64(z.evaluatedSegs))
	chosen := &z.best[idx]
	if chosen.selected {
		z.winSelected = true
		z.winIndex = chosen.winIdx
		z.winSummary = chosen.sum
		winVec := chosen.v
		adjust := documentAdjustment{kind: winningSegment}
		if z.keep != nil {
			z.keep.output.adjust = adjust
			z.keep.output.segment = z.saved.best[idx]
		}
		adjust.apply(&winVec)
		if z.detail != nil {
			z.rep.DominantGenre = "attack"
			z.detail.multi(z.rep, idx, &winVec)
		}
		return winVec, chosen.need
	}
	if z.rep.HighDensityBomb {
		z.typical = z.compact
	}
	z.winSelected = false
	z.winIndex = 0
	z.winSummary = z.reference
	baseVec := z.typical.v
	adjust := documentAdjustment{kind: representativeSegment, profile: z.profile, minJS: z.rep.MinifiedJSCoherence, source: z.rep.SourceCodeCoherence,
		article: authenticArticle, articleEvidence: z.docSegHits >= 1 || z.rep.FencedAttackRatio >= 0.50, outer: z.outerDocJSON, clean: z.lexClean}
	if z.keep != nil {
		z.keep.output.adjust = adjust
		if z.rep.HighDensityBomb {
			z.keep.output.segment = z.saved.compact
		} else {
			z.keep.output.segment = z.saved.typical
		}
	}
	z.rep.DominantGenre = adjust.apply(&baseVec)
	if z.detail != nil {
		z.detail.multi(z.rep, idx, nil)
	}
	return baseVec, z.typical.need
}
