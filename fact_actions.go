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
	independent [ragel.FlagWords]uint64
	chains      int
}

var standaloneActions = sync.OnceValues(func() (*payloadActions, error) {
	program, ids := declaredPayload()
	a, err := ragel.CompileFlowActions(program, ragel.FlowActionSpec{
		Selection:  vecplan.DocumentSelection(),
		Through:    vecplan.ShortActions(ids.subs.uriRedir, ids.subs.shortShellTail),
		Languages:  vecplan.ContainerLanguages(byteStringPlan, containerPlan, formContainerPlan),
		Partitions: vecplan.DocumentSections(), Intervals: vecplan.DocumentIntervals(),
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
	numbers := &coordinateIDs{flags: ids.flags, slots: ids.slots, regs: ids.regs, chains: ids.ids, independent: mask}
	return &payloadActions{a, numbers, ids, mask, program.NumChains()}, nil
})

func (p *payloadActions) project(f *ragel.FieldFacts, a ragel.FlowActions, spelling ragel.ActionSpelling, profile SensitivityProfile) projector.Projection {
	return p.projectFor(f, a, spelling, profile, nil)
}

func (p *payloadActions) projectFor(f *ragel.FieldFacts, a ragel.FlowActions, spelling ragel.ActionSpelling, profile SensitivityProfile, detail *documentProjection) projector.Projection {
	return p.projectObserved(f, a, spelling, profile, detail, nil)
}

func (p *payloadActions) projectObserved(f *ragel.FieldFacts, a ragel.FlowActions, spelling ragel.ActionSpelling, profile SensitivityProfile, detail *documentProjection, keep *payloadCapture) projector.Projection {
	var v PVec2x
	parts := a.Partitions()
	if a.Status() != 0 {
		return projector.PayloadResult(f, a, v, projector.NeedAction)
	}
	if parts.Status != 0 || parts.Count() == 0 || !f.Raw.Surface.Committed {
		return projector.PayloadResult(f, a, v, projector.NeedSegment)
	}
	if parts.Count() > 1 {
		env, ok := a.Envelope()
		if !ok || env.Width != spelling.Width {
			return projector.PayloadResult(f, a, v, projector.NeedSegment)
		}
		v, need := p.document(a, parts, env, f.Raw.ContainsByte(';'), profile, detail, keep)
		return projector.PayloadResult(f, a, v, need)
	}
	st, act := a.Statistics(), a.Results()
	n := st.BytesTotal
	if n != spelling.Width || a.Status() != 0 || !act.Available(ragel.TrackRaw) || st.HasDecoded && !act.Available(ragel.TrackDecoded) || st.B64Len > 0 && !act.Available(ragel.TrackBase64) {
		return projector.PayloadResult(f, a, v, projector.NeedAction)
	}
	if n <= maxPendingScalar && !spelling.Reduced && f.Raw.HasTerminal {
		if t := classifyTerminal(f.Raw.Terminal); t.admitted {
			if keep != nil {
				keep.output.terminal = t
			}
			v = t.project(false)
			if detail != nil {
				detail.out = DocumentReport{ScannedBytes: n, SegmentCount: 1, DominantGenre: "structured"}
				if t.kind == cleanIdent && v[Dim2xSuppressCleanStruct] < .65 {
					detail.out.DominantGenre = "prose"
				}
			}
			return projector.PayloadResult(f, a, v, 0)
		}
	}
	part, _ := parts.At(0)
	if part.Start != 0 || part.End != n {
		return projector.PayloadResult(f, a, v, projector.NeedSegment)
	}
	sp := partSpan(part)
	in := p.inputs(&st, act)
	d := segmentPolicy{sp: sp, whole: n, unclosed: parts.Unclosed, imbalance: parts.Imbalance, outer: in.outerJSON(ragel.TrackRaw), focus: true, profile: profile, detail: detail}
	if keep != nil {
		d.retain = &keep.output.segment
	}
	sum, _ := p.summarize(a, in, sp, 0, d.outer)
	v, need := p.vector(a, d, sum)
	return projector.PayloadResult(f, a, v, need)
}

type segmentPolicy struct {
	retain                        *coordinateFacts
	detail                        *documentProjection
	sp                            SegmentSpan
	whole, imbalance              int
	unclosed, outer, focus, reuse bool
	profile                       SensitivityProfile
}

func partSpan(p ragel.Partition) SegmentSpan {
	return SegmentSpan{Start: p.Start, End: p.End, Kind: SegmentKind(p.Kind), StartsFence: p.Enclosed}
}
func (p *payloadActions) inputs(st *ragel.StreamStats, act ragel.ActionFacts) chainInput {
	return chainInput{genreInput{st, act, &p.flags, &p.slots}, &p.ids, &p.regs, p.chains}
}
func (p *payloadActions) summarize(a ragel.FlowActions, in chainInput, sp SegmentSpan, init ragel.ContextFlag, outer bool) (sum segmentSummary, ops int) {
	n := in.stats.BytesTotal
	ops, ctx := in.prepareSummary(n, sp, init, outer, &sum)
	if !sum.zeroChainHits {
		var answer documentAnswers
		if !ctx.empty() {
			answer = resolveDocumentAnswers(in.actions, &p.flags, &p.ids, ctx, in.stats.HasDecoded)
		}
		in.finishSummary(n, init, a.Coordinates(), answer, &sum)
	}
	return sum, ops
}

func (p *payloadActions) vector(a ragel.FlowActions, d segmentPolicy, sum segmentSummary) (PVec2x, projector.Requirement) {
	var v PVec2x
	var need projector.Requirement
	st, act := a.Statistics(), a.Results()
	n := st.BytesTotal
	if n == 0 || n != d.sp.End-d.sp.Start || a.Status() != 0 || !act.Available(ragel.TrackRaw) || st.HasDecoded && !act.Available(ragel.TrackDecoded) || st.B64Len > 0 && !act.Available(ragel.TrackBase64) {
		return v, projector.NeedAction
	}
	in := p.inputs(&st, act)
	var cv canonicalView
	if !d.reuse {
		cv.syncFromStats(&st)
	}
	var columns operatorColumns
	q := vectorFrame{frameInputs: frameInputs{profile: d.profile, whole: d.whole, segment: n, width: n, unclosed: d.unclosed, imbalance: d.imbalance}}
	q.scores, q.pairs = q.prepare(&in, &cv, d.sp, &sum, d.outer, d.reuse, &columns)
	if d.focus && q.allowsFocus() {
		gate := vecplan.FocusWindow()
		repeated, known := a.Repetition()
		end := int(act.Register(ragel.TrackRaw, p.regs.scriptEnd))
		element := end > 0 && end < n && n <= defaultTargetSegmentBytes && !sum.inCodeFence && !st.HasFences
		needle := sum.unfencedAtkScore >= .72 && sum.needleRelFrom >= 0 && sum.needleRelTo > sum.needleRelFrom && (n >= gate.FullWidth || n >= gate.MinWidth && (repeated || !known))
		if element || needle {
			view, ok := a.SelectWindow(ragel.WindowRequest{Prefix: element, Anchor: needle, Start: int(sum.needleRelFrom), End: int(sum.needleRelTo)})
			if !ok || view.Status != 0 {
				need |= projector.NeedFocus
			} else if view.Selected {
				// The local distribution replaces only the primitive and byte
				// measurements. cv, sum, q.scores and q.pairs belong to the parent.
				a = view.Actions
				act, st = a.Results(), a.Statistics()
				n = st.BytesTotal
				q.width = n
			}
		}
	}
	raw := a.Literals(ragel.TrackRaw)
	pi := primitiveInput{stats: &st, cv: &cv, flags: &p.flags, regs: &p.regs, ids: &p.ids, independent: &p.independent, actions: act.Scalars(), docTerms: documentOperandsFrom(raw)}
	if d.retain != nil {
		d.retain.capture(&q, &pi, &sum, p.numbers, d.focus)
	}
	h := shannonEntropyMasked(&st.Freq, &st.RawByteMask, n)
	if !q.coordinates(&pi, &p.slots, h, &sum, &v, nil) {
		if q.wantsWitness(&sum) {
			w := segmentWitness{ready: true, decodedReady: true}
			if observedTerms(raw).narrowing(&st) {
				if st.Narrowing.Count > 0 && !st.Narrowing.HasText {
					need |= projector.NeedNarrowing
				}
				w.ghost, w.ghostOK = evaluateGhostNarrowing(st.Narrowing, false, true)
			}
			// The vector consumer has no use for document metadata. Once a
			// strong primitive is present, apply() cannot raise a coordinate
			// through either classical lane. Other consumers still need metadata.
			strong := hasStrongPrimitive(&v)
			if !strong && observedTerms(raw).vectorWitness(n, &st.RawTrim, &st.RawByteMask, act, ragel.TrackRaw, &p.flags, a, &w) {
				need |= projector.NeedPrimary
			}
			if st.HasDecoded && st.NormLen > 0 && !equivalentCaseFold(&st, n) && !strong && !w.rawOK && observedTerms(a.Literals(ragel.TrackDecoded)).vectorWitness(st.NormLen, &st.NormTrim, &st.NormByteMask, act, ragel.TrackDecoded, &p.flags, a, &w) {
				need |= projector.NeedNormalized
			}
			if d.retain != nil {
				d.retain.witness = w
			}
			q.consumeWitness(&w, &v, &sum, &st)
		}
		var doc documentScores
		if q.wantsDocument(&sum) {
			score := func(t ragel.TrackKind, key ragel.RegID) float32 { return float32(act.Register(t, key)) * .01 }
			if st.Freq[0] == 0 && n >= 4 {
				doc.regex = score(ragel.TrackRaw, p.regs.regexRuleScore)
			}
			if doc.regex == 0 && q.decoded && cv.urlEncBytes >= 3 && st.NormLen >= 4 {
				doc.regex = score(ragel.TrackDecoded, p.regs.regexRuleScore)
			}
			if doc.regex < .8 && q.mayUseConfig(&p.ids, &v) {
				if q.act.cleanSystemd {
					doc.log = .94
				} else {
					if st.Freq[0] == 0 && n >= 24 {
						doc.log = score(ragel.TrackRaw, p.regs.cfgLogScore)
					}
					if doc.log == 0 && q.decoded && cv.urlEncBytes >= 3 && st.NormLen >= 24 {
						doc.log = score(ragel.TrackDecoded, p.regs.cfgLogScore)
					}
				}
			}
		}
		if d.retain != nil {
			d.retain.document = doc
		}
		q.finish(&pi, &p.slots, doc, &sum, &v, nil)
	}
	if d.focus {
		minJS, source := v[Dim2xSuppressMinifiedJS], v[Dim2xSuppressSourceCode]
		eff, genre := finalizeSingleSegmentGenre(&v, &sum, d.profile)
		if d.detail != nil {
			d.detail.single(&v, &sum, d.whole, operatorHits(act), minJS, source, eff, genre)
		}
	}
	return v, need
}
