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
}

func (p *payloadActions) isolated(a ragel.FlowActions, outer bool) intervalVector {
	st := a.Statistics()
	sp := SegmentSpan{End: st.BytesTotal}
	sum, _ := p.summarize(a, p.inputs(&st, a.Results()), sp, 0, outer)
	v, need := p.vector(a, segmentPolicy{sp: sp, whole: sp.End, profile: SensitivityStrict, unclosed: true, imbalance: 1, outer: outer}, sum)
	return intervalVector{v, need}
}

// The primary can prefer a stronger full interval. Secondary findings keep
// the local spelling. Materialize each requested projection at most once.
func (p *payloadActions) standout(a ragel.FlowActions, ev *segmentSummary, outer, primary, secondary bool) (main, other intervalVector) {
	n := ev.span.End - ev.span.Start
	if !ev.inCodeFence && ev.needleRelFrom >= 0 && ev.needleRelTo > ev.needleRelFrom && (primary && n > 64 || secondary && n > 200) {
		w, ok := a.SelectWindow(ragel.WindowRequest{Anchor: true, Independent: true, Start: int(ev.needleRelFrom), End: int(ev.needleRelTo)})
		if !ok || w.Status != 0 {
			main.need = projector.NeedFocus
			return main, main
		}
		if w.Selected {
			main = p.isolated(w.Actions, outer)
			other = main
			wholePrimary := primary && main.need == 0 && maxVecPrimitive(&main.v) < .25
			wholeSecondary := secondary && n <= 200
			if wholePrimary || wholeSecondary {
				whole := p.isolated(a, outer)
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
	main = p.isolated(a, outer)
	return main, main
}

func (p *payloadActions) representative(a ragel.FlowActions, d segmentPolicy, ev segmentSummary, dense bool) intervalVector {
	d.reuse = ev.strictAtkScore == 0 && !ev.hasEnc && ev.packerSignal == 0 && ev.protoFmtSignal == 0
	d.sp = ev.span
	if dense || d.reuse {
		var ok bool
		a, ok = a.PartitionPrefix(dense)
		if !ok || a.Status() != 0 {
			return intervalVector{need: projector.NeedFocus}
		}
		d.sp.End = d.sp.Start + a.Statistics().BytesTotal
	}
	if !d.reuse {
		st := a.Statistics()
		ev, _ = p.summarize(a, p.inputs(&st, a.Results()), d.sp, 0, d.outer)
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

func (p *payloadActions) consider(a ragel.FlowActions, ev *segmentSummary, outer bool, profile SensitivityProfile, best *[4]intervalWinner, detail *documentProjection, i int) {
	var scores [4]float32
	var winners uint8
	for k := range best {
		eff := sectionScore(ev, profile, k)
		scores[k] = eff
		prev := &best[k]
		if eff < .48 || eff < prev.score || eff == prev.score && ev.maxChainDepth <= prev.depth {
			continue
		}
		*prev = intervalWinner{score: eff, depth: ev.maxChainDepth}
		if k&2 == 0 || profile == SensitivityStrict || ev.hardExploit {
			winners |= 1 << k
		}
	}
	var keep uint8
	if detail != nil {
		keep = detail.admit(scores, ev.maxChainDepth)
	}
	if winners|keep == 0 {
		return
	}
	main, other := p.standout(a, ev, outer, winners != 0, keep != 0)
	for k := range best {
		if winners&(1<<k) != 0 {
			best[k].selected = true
			best[k].intervalVector = main
		}
	}
	if keep != 0 {
		detail.record(a, ev, i, scores, keep, other)
	}
}

func sectionSubstantial(st *ragel.StreamStats) bool {
	n := st.BytesTotal
	for i := 0; i <= 32; i++ {
		n -= int(st.Freq[i])
	}
	return n >= 40
}

func (p *payloadActions) document(a ragel.FlowActions, parts ragel.PartitionFacts, env ragel.PartitionEnvelope, semi bool, profile SensitivityProfile, detail *documentProjection) (PVec2x, projector.Requirement) {
	numSegs := parts.Count()
	outerDocJSON := vecplan.OuterObject(env, semi)

	d := segmentPolicy{whole: env.Width, profile: profile, unclosed: parts.Unclosed, imbalance: parts.Imbalance, outer: outerDocJSON}
	lexClean := !parts.Unclosed && parts.Imbalance <= 3
	rep := DocumentReport{SegmentCount: numSegs}
	limit := DefaultTopNFindings
	if detail != nil {
		limit = detail.limit
	}
	var typical, compact intervalVector
	var best [4]intervalWinner
	var first [2]float32
	haveTypical := false
	var strictScore float32
	anySpanFenced := false
	for i := 0; i < numSegs; i++ {
		sp, _ := parts.At(i)
		if sp.Enclosed || sp.Kind == ragel.PartRun || sp.Kind == ragel.PartBlock {
			anySpanFenced = true
			break
		}
	}
	curCtx := ragel.ContextFlag(0)
	jsSegHits := 0
	srcSegHits := 0
	docSegHits := 0
	nonTrivialSegs := 0
	var jsSum, jsSqSum float64
	var maxPacker, maxWebshellIn float32
	totalUnfencedProseBytes := 0
	var fencedAtkMass, totalAtkMass float64

	evaluatedSegs := 0
	denseSegCount := 0
	totalUnfencedOpHits := 0
	confidentAtkSegs := 0
	encFloodSegs := 0
	encFloodDetected := false

	floodActive := false
	floodPrimed := false
	var floodCharMask [4]uint64
	var floodEval segmentSummary

	var encFloodCharMask [4]uint64
	var encFloodEval segmentSummary

	denseAtkActive := false
	var denseAtkCharMask [4]uint64
	var denseAtkEval segmentSummary

	for i := 0; i < numSegs; i++ {
		part, _ := parts.At(i)
		sp := partSpan(part)
		n := sp.End - sp.Start
		evaluatedSegs = i + 1
		rep.ScannedBytes = sp.End
		fenced := sp.StartsFence || part.Kind == ragel.PartRun || part.Kind == ragel.PartBlock
		inFenceBefore := sp.StartsFence || curCtx&ragel.CtxCodeFenceMask != 0
		init := curCtx
		if !fenced {
			init = 0
		}
		seg, ok := a.NextPartitionWithLimit(i, init, encFloodSegs >= 2 && i+1 < numSegs)
		if !ok || seg.Status() != 0 {
			return PVec2x{}, projector.NeedSegment
		}
		st, act := seg.Statistics(), seg.Results()
		if st.BytesTotal != n || !act.Available(ragel.TrackRaw) {
			return PVec2x{}, projector.NeedAction
		}
		cm := st.RawByteMask
		foldPreScanMask(&cm)
		nonTrivial := sectionSubstantial(&st)
		var ev segmentSummary
		switch {
		case !inFenceBefore && floodActive && denseSegCount >= 2 && i+1 < numSegs && isByteMaskSubset(cm, floodCharMask):
			ev = floodEval
			ev.span = sp
			rep.TopNTruncated = true
			denseSegCount++
			totalUnfencedOpHits += 24
		case !inFenceBefore && denseAtkActive && i+1 < numSegs && isByteMaskSubset(cm, denseAtkCharMask):
			ev = denseAtkEval
			ev.span = sp
			rep.TopNTruncated = true
			denseSegCount++
			totalUnfencedOpHits += 24
		case !inFenceBefore && encFloodDetected && encFloodSegs >= 2 && i+1 < numSegs && isByteMaskSubset(cm, encFloodCharMask):
			ev = encFloodEval
			ev.span = sp
			rep.TopNTruncated = true
			encFloodSegs++
		default:
			var segOpHits int
			view, offset := seg, 0
			if !inFenceBefore && floodActive && denseSegCount >= 2 && i+1 == numSegs && isByteMaskSubset(cm, floodCharMask) {
				rep.TopNTruncated = true
				view, offset, ok = seg.PartitionTail()
				if !ok || view.Status() != 0 {
					return PVec2x{}, projector.NeedFocus
				}
				st, act = view.Statistics(), view.Results()
			}
			m := st.BytesTotal
			ev, segOpHits = p.summarize(view, p.inputs(&st, act), sp, init, outerDocJSON)
			if offset > 0 && ev.needleRelFrom >= 0 {
				ev.needleRelFrom += int32(offset)
				ev.needleRelTo += int32(offset)
			}
			segHasFence := act.FenceTransitions(ragel.TrackRaw) > 0
			endCtx := view.FinalContext()
			hasFence := init&ragel.CtxCodeFenceMask != 0 || fenced || segHasFence
			segIsDense := !hasFence && (segOpHits >= 20 && m >= 1280 || segOpHits >= 14 && m >= 640 && segOpHits*64 >= m)
			segIsEncFlood := seg.ReducedLimit() || m >= 1024 && (st.URLEncBytes*3 >= m || st.HexUniEsc >= 32 || st.HTMLEntCount >= 32)
			if segHasFence {
				anySpanFenced = true
			}
			ev.inCodeFence = sp.StartsFence || sp.Kind == SegKindMarkdownFence || sp.Kind == SegKindHTMLCodeBlock
			if ev.inCodeFence {
				curCtx = endCtx
			} else {
				curCtx = 0
			}

			if !ev.inCodeFence {
				totalUnfencedOpHits += segOpHits
				if segIsDense {
					denseSegCount++
					if n >= 5120 {
						denseSegCount++
					}
				}
			}
			if segIsEncFlood && ev.strictAtkScore < 0.48 {
				encFloodSegs++
				encFloodEval = ev
				encCM := cm
				for w := 0; w < 4; w++ {
					encFloodCharMask[w] |= encCM[w]
				}
				if encFloodSegs >= 2 {
					encFloodDetected = true
				}
			}
			if !denseAtkActive && segIsDense && !ev.hasEnc && !ev.inCodeFence && !segHasFence &&
				ev.unfencedAtkScore >= 0.80 {
				denseAtkActive = true
				denseAtkCharMask = cm
				denseAtkEval = ev
			}
			if !floodActive && segIsDense && !ev.hasEnc && !ev.inCodeFence && !segHasFence &&
				ev.unfencedAtkScore < 0.48 {
				if segOpHits >= 12 || ev.maxChainDepth <= 0.50 || floodPrimed {
					floodActive = true
					floodCharMask = cm
					floodEval = ev
				} else {
					floodPrimed = true
				}
			}
		}

		if nonTrivial {
			nonTrivialSegs++
			if !ev.inCodeFence {
				jsVal := float64(ev.minJSSignal)
				jsSum += jsVal
				jsSqSum += jsVal * jsVal
				if ev.minJSSignal >= 0.45 {
					jsSegHits++
				}
				if ev.sourceCodeSignal >= 0.45 {
					srcSegHits++
				}
			}
			if ev.docArticleSignal >= 0.40 || ev.inCodeFence {
				docSegHits++
			}
		}
		if ev.packerSignal > maxPacker {
			maxPacker = ev.packerSignal
		}
		if ev.webshellInSignal > maxWebshellIn {
			maxWebshellIn = ev.webshellInSignal
		}
		if !ev.inCodeFence {
			totalUnfencedProseBytes += ev.unfencedProseByte
		}
		if ev.inCodeFence && ev.strictAtkScore >= 0.45 {
			fencedAtkMass += float64(ev.strictAtkScore)
			totalAtkMass += float64(ev.strictAtkScore)
		} else if !ev.inCodeFence && ev.unfencedAtkScore >= 0.45 {
			totalAtkMass += float64(ev.unfencedAtkScore)
		}

		if i < 2 {
			first[i] = ev.minJSSignal
		}
		strictRepresentative := profile == SensitivityStrict && ev.strictAtkScore >= .48 && ev.strictAtkScore > strictScore
		if strictRepresentative {
			strictScore = ev.strictAtkScore
		}
		if i == 0 || strictRepresentative || (!haveTypical && !ev.inCodeFence && ev.trimLen >= 48) {
			haveTypical = strictRepresentative || !ev.inCodeFence && ev.trimLen >= 48
			typical = p.representative(seg, d, ev, false)
			compact = typical
			if n > 512 {
				compact = p.representative(seg, d, ev, true)
			}
		}
		// A reused density estimate cannot carry an anchor past this interval.
		if int(ev.needleRelTo) > n || int(ev.needleRelFrom) >= n {
			ev.needleRelFrom, ev.needleRelTo = -1, -1
		}
		p.consider(seg, &ev, outerDocJSON, profile, &best, detail, i)
		// Streaming Top-N Attack Early Bailout: once topN irrevocable unfenced attack segments
		// saturate during a high-density attack flood, stop scanning trailing bomb segments immediately!
		if !ev.inCodeFence && ev.unfencedAtkScore >= 0.80 &&
			(ev.hardExploit || (!anySpanFenced && jsSegHits == 0 && srcSegHits == 0 && docSegHits == 0 &&
				ev.minJSSignal < 0.35 && ev.sourceCodeSignal < 0.35)) {
			confidentAtkSegs++
			if !anySpanFenced && confidentAtkSegs >= limit && denseSegCount >= 2 {
				rep.HighDensityBomb = true
				if i+1 < numSegs {
					rep.TopNTruncated = true
				}
				break
			}
		}
	}
	denomSeg := float64(maxInt(nonTrivialSegs, 1))
	if !outerDocJSON && env.Starts == 0 && maxPacker < 0.50 && maxWebshellIn < 0.50 {
		jsMean := jsSum / denomSeg
		jsVar := (jsSqSum / denomSeg) - jsMean*jsMean
		if jsVar < 0 {
			jsVar = 0
		}
		cv := 0.0
		if jsMean > 0.05 {
			cv = math.Sqrt(jsVar) / jsMean
		}
		stability := math.Max(0.42, 1.0-0.28*cv)
		jsCov := float64(jsSegHits) / denomSeg
		hasOpeningJSModuleHdr := !anySpanFenced && evaluatedSegs >= 2 && jsSegHits >= 2 &&
			(docSegHits == 0 || float64(docSegHits) <= float64(jsSegHits)*0.5) &&
			(first[0] >= 0.48 || first[1] >= 0.48) &&
			(float64(totalUnfencedProseBytes) < float64(maxInt(rep.ScannedBytes, 1))*0.35 || evaluatedSegs >= 8)
		if jsCov >= 0.15 || jsMean >= 0.18 || hasOpeningJSModuleHdr {
			rep.MinifiedJSCoherence = clamp01((0.60*jsCov + 0.62*jsMean) * stability)
			if ((jsSegHits >= 1 && docSegHits == 0 && totalUnfencedProseBytes == 0) || hasOpeningJSModuleHdr) && rep.MinifiedJSCoherence < 0.52 {
				rep.MinifiedJSCoherence = 0.52
			}
		}
		srcCov := float64(srcSegHits) / denomSeg
		if srcCov >= 0.24 || (srcSegHits >= 1 && docSegHits == 0 && totalUnfencedProseBytes == 0) {
			rep.SourceCodeCoherence = clamp01(0.46 + 0.72*srcCov)
		}
	}

	if totalAtkMass > 0 {
		rep.FencedAttackRatio = clamp01(fencedAtkMass / totalAtkMass)
	}

	// 2. Compute Effective Segment Attack Scores, OperatorDensity, HighDensityBomb & Outlier Contrast
	isCoherentCodeOrJS := rep.MinifiedJSCoherence >= 0.45 || rep.SourceCodeCoherence >= 0.45
	authenticArticle := totalUnfencedProseBytes >= 140 && (docSegHits >= 2 || (evaluatedSegs >= 2 && docSegHits >= 1))

	scannedKB := float64(maxInt(rep.ScannedBytes, 256)) / 1024.0
	opsPerKB := float64(totalUnfencedOpHits) / scannedKB
	rep.OperatorDensity = clamp01(opsPerKB / 24.0)
	if encFloodDetected || denseSegCount >= 3 ||
		(rep.ScannedBytes >= 4096 && totalUnfencedOpHits >= 64 && opsPerKB >= 14.0) {
		rep.HighDensityBomb = true
	}

	idx := 0
	if authenticArticle {
		idx |= 1
	}
	if isCoherentCodeOrJS {
		idx |= 2
	}
	chosen := &best[idx]
	if chosen.selected {
		winVec := chosen.v
		for d := Dim2xSuppressProse; d <= Dim2xSuppressCleanStruct; d++ {
			winVec[d] = 0
		}
		winVec[DimNaturalTextLike] *= 0.12
		winVec[DimStructuredLike] *= 0.15
		if winVec[Dim2xMultiPrimConfirm] < 0.85 {
			winVec[Dim2xMultiPrimConfirm] = 0.85
		}
		if detail != nil {
			rep.DominantGenre = "attack"
			detail.multi(rep, idx, &winVec)
		}
		return winVec, chosen.need
	}
	if rep.HighDensityBomb {
		typical = compact
	}
	baseVec := typical.v
	switch {
	case rep.MinifiedJSCoherence >= 0.45 && rep.MinifiedJSCoherence >= rep.SourceCodeCoherence:
		rep.DominantGenre = "minified_js"
		if profile != SensitivityStrict {
			dampBenignDocumentPrimitives(&baseVec)
		}
		if sc := clamp01(float64(rep.MinifiedJSCoherence)*0.35 + 0.65); sc > baseVec[Dim2xSuppressMinifiedJS] {
			baseVec[Dim2xSuppressMinifiedJS] = sc
		}
	case rep.SourceCodeCoherence >= 0.45:
		rep.DominantGenre = "source_code"
		if profile != SensitivityStrict {
			dampBenignDocumentPrimitives(&baseVec)
		}
		if sc := clamp01(float64(rep.SourceCodeCoherence)*0.35 + 0.65); sc > baseVec[Dim2xSuppressSourceCode] {
			baseVec[Dim2xSuppressSourceCode] = sc
		}
	case authenticArticle && (docSegHits >= 1 || rep.FencedAttackRatio >= 0.50):
		rep.DominantGenre = "tech_article"
		if profile != SensitivityStrict {
			dampBenignDocumentPrimitives(&baseVec)
			baseVec[DimURIPathLike] = 0
		}
		if baseVec[DimNaturalTextLike] < 0.82 {
			baseVec[DimNaturalTextLike] = 0.82
		}
		if baseVec[Dim2xSuppressArticleHTML] < 0.96 {
			baseVec[Dim2xSuppressArticleHTML] = 0.96
		}
		if baseVec[Dim2xSuppressProse] < 0.92 {
			baseVec[Dim2xSuppressProse] = 0.92
		}
	case (outerDocJSON || baseVec[DimStructuredLike] >= 0.80) && lexClean:
		rep.DominantGenre = "structured"
		if profile != SensitivityStrict {
			dampBenignDocumentPrimitives(&baseVec)
		}
		if baseVec[DimStructuredLike] < 0.94 {
			baseVec[DimStructuredLike] = 0.94
		}
		if baseVec[Dim2xSuppressCleanStruct] < 0.92 {
			baseVec[Dim2xSuppressCleanStruct] = 0.92
		}
	case baseVec[Dim2xSuppressCleanStruct] >= 0.70 && !outerDocJSON:
		rep.DominantGenre = "structured"
	default:
		rep.DominantGenre = "prose"
		if authenticArticle && profile != SensitivityStrict {
			dampBenignDocumentPrimitives(&baseVec)
			baseVec[DimURIPathLike] = 0
			if baseVec[DimNaturalTextLike] < 0.82 {
				baseVec[DimNaturalTextLike] = 0.82
			}
			if baseVec[Dim2xSuppressProse] < 0.94 {
				baseVec[Dim2xSuppressProse] = 0.94
			}
		}
	}

	if profile == SensitivityCodeAndDocSafe {
		for d := Dim2xSuppressProse; d <= Dim2xSuppressArticleHTML; d++ {
			if baseVec[d] > 0.50 {
				baseVec[d] = clamp01(float64(baseVec[d]) * 1.15)
			}
		}
	}
	if detail != nil {
		detail.multi(rep, idx, nil)
	}
	return baseVec, typical.need
}
