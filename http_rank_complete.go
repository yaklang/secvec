//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// rankPlan holds the declaration identifiers required for the entire
// payload prefix. Runtime inputs are completed read-only region facts.
type rankPlan struct {
	flags       *payloadFlagIDs
	slots       *payloadSlotIDs
	regs        *payloadRegIDs
	subs        *payloadSubIDs
	ids         *payloadChainIDs
	independent *[ragel.FlagWords]uint64
	count       int
}

// A request is a continuation in a single, ordered projection. Only
// numerical state and operator columns survive a request for evidence.
type rankPhase uint16

const (
	rankComplete rankPhase = iota
	rankContext
	rankFocus
	rankClosedWitness
	rankWitness
	rankDocument
)

type rankDraft struct {
	phase   rankPhase
	context documentQuestions
	need    projectionChoice
	frame   vectorFrame
}

// Rebind the current view at each phase. A phase cannot retain a lane,
// a pointer to the caller's statistics copy, or an input spelling.
type rankInput struct {
	w                 *HTTPRegionWorkspace
	index             int
	out               ragel.RegionOutput
	stats             *ragel.StreamStats
	acts              ragel.ActionFacts
	terms, normalized ragel.LiteralProjection
	coords            ragel.DecodedCoordinates
	narrowing         ragel.NarrowingFacts
	keep              bool
}

func (p rankPlan) chain(in *rankInput) chainInput {
	return chainInput{genreInput{in.stats, in.acts, p.flags, p.slots}, p.ids, p.regs, p.count}
}
func (p rankPlan) primitives(in *rankInput, r *rankedProjection) primitiveInput {
	return primitiveInput{stats: in.stats, cv: &r.view, flags: p.flags, regs: p.regs, ids: p.ids, independent: p.independent,
		keepTypeEvidence: in.keep, actions: in.acts.Scalars(), docTerms: documentOperandsFrom(in.terms)}
}

func (p rankPlan) open(r *rankedProjection, in *rankInput, n int, outer bool) {
	r.value = PVec2x{}
	r.witness = segmentWitness{}
	r.view.syncFromStats(in.stats)
	c := p.chain(in)
	_, r.draft.context = c.prepareSummary(n, SegmentSpan{End: n, Kind: SegKindPlain}, 0, outer, &r.summary)
	r.draft.phase = rankContext
}

// Complete the chain vote before choosing any separately bounded
// subspan. The field-wide view stays attached to the original interval.
func (p rankPlan) bind(r *rankedProjection, in *rankInput, cols *operatorColumns, answer documentAnswers) {
	c := p.chain(in)
	sum := &r.summary
	n := sum.span.End
	if !sum.zeroChainHits {
		c.finishSummary(n, 0, in.out.Facts().Coordinates(), answer, sum)
	}
	q := &r.draft.frame
	*q = vectorFrame{frameInputs: frameInputs{profile: SensitivityBalanced, whole: n, segment: n, width: n, unclosed: in.stats.LexUnclosedQuote, imbalance: in.stats.LexBracketImb}}
	q.scores, q.pairs = q.prepare(&c, &r.view, sum.span, sum, sum.docOuterJSON, false, cols)
	r.draft.phase = rankFocus
}

func (p rankPlan) emit(r *rankedProjection, in *rankInput, h float64, late *pendingSpectrum) {
	q, sum, st := &r.draft.frame, &r.summary, in.stats
	pi := p.primitives(in, r)
	if q.coordinates(&pi, p.slots, h, sum, &r.value, late) {
		if !mayHaveGhostBits(st.RawByteMask) && st.BytesTotal == q.width {
			if !in.acts.Available(ragel.TrackRaw) || observedTerms(in.terms).classical(st.BytesTotal, &st.RawTrim, &st.RawByteMask, classicalExclusions(in.acts, ragel.TrackRaw, p.flags)) {
				if resolveClosedWitnessOutput(in.w, in.index, in.out, in.acts, p.flags, &r.witness) {
					r.seal()
					return
				}
				r.draft.phase = rankClosedWitness
				return
			}
			r.witness.ready, r.witness.decodedReady = true, true
		}
		r.seal()
		return
	}
	if q.wantsWitness(sum) {
		r.draft.need = p.requestWitness(in, q.width)
		if r.draft.need != 0 {
			var narr ragel.NarrowingFacts
			if r.draft.need&needNarrowing != 0 {
				narr = in.out.Facts().Narrowing()
			}
			if resolveRankWitnessOutput(in.w, in.index, in.out, in.acts, narr, p.flags, &r.witness,
				st.HasDecoded && st.NormLen > 0 && !equivalentCaseFold(st, q.width),
				r.draft.need&needNarrowing != 0, r.draft.need&needRawClassical != 0, r.draft.need&needDerivedClassical != 0) {
				q.consumeWitness(&r.witness, &r.value, &r.summary, st)
				p.afterWitness(r, in, late)
				return
			}
			r.draft.phase = rankWitness
			return
		}
		r.witness.ready = q.width == q.segment
		r.witness.decodedReady = equivalentCaseFold(st, q.width) || st.HasDecoded && st.NormLen > 0
	}
	p.afterWitness(r, in, late)
}

func (p rankPlan) requestWitness(in *rankInput, width int) (need projectionChoice) {
	st, a := in.stats, in.acts
	if st.BytesTotal != width {
		return needNarrowing | needRawClassical | needDerivedClassical
	}
	raw := observedTerms(in.terms)
	if raw.narrowing(st) {
		need |= needNarrowing
	}
	if !a.Available(ragel.TrackRaw) || raw.classical(width, &st.RawTrim, &st.RawByteMask, classicalExclusions(a, ragel.TrackRaw, p.flags)) {
		need |= needRawClassical
	}
	if st.HasDecoded && st.NormLen != 0 && !equivalentCaseFold(st, width) &&
		(!a.Available(ragel.TrackDecoded) || observedTerms(in.out.Literals(ragel.TrackDecoded)).classical(st.NormLen, &st.NormTrim, &st.NormByteMask, classicalExclusions(a, ragel.TrackDecoded, p.flags))) {
		need |= needDerivedClassical
	}
	return
}

func (p rankPlan) afterWitness(r *rankedProjection, in *rankInput, late *pendingSpectrum) {
	q, st := &r.draft.frame, in.stats
	var doc documentScores
	if q.wantsDocument(&r.summary) {
		if st.BytesTotal != q.width || st.Freq[0] == 0 && possibleRankDocument(st.BytesTotal, st.Spaces, &st.RawTrim, &st.RawByteMask) ||
			q.decoded && r.view.urlEncBytes >= 3 && possibleRankDocument(st.NormLen, st.NormSpaces, &st.NormTrim, &st.NormByteMask) {
			if st.BytesTotal != q.width {
				r.draft.phase = rankDocument
				return
			}
			doc = resolveRankDocumentScores(in.out, in.acts, p.regs, p.subs, q.decoded, st.Freq[0] == 0, q.width, st.NormLen, r.view.urlEncBytes, q.mayUseConfig(p.ids, &r.value), q.act.cleanSystemd)
		} else if q.act.cleanSystemd && q.mayUseConfig(p.ids, &r.value) {
			doc.log = .94
		}
	}
	p.close(r, in, doc, late)
}
func (p rankPlan) close(r *rankedProjection, in *rankInput, doc documentScores, late *pendingSpectrum) {
	pi := p.primitives(in, r)
	r.draft.frame.finish(&pi, p.slots, doc, &r.summary, &r.value, late)
	r.seal()
}

func (r *rankedProjection) seal() {
	finalizeSingleSegmentGenre(&r.value, &r.summary, SensitivityBalanced)
	r.draft.phase = rankComplete
}

func (p rankPlan) project(w *HTTPRegionWorkspace, index int, r *rankedProjection, out ragel.RegionOutput, st *ragel.StreamStats, a ragel.ActionFacts, columns *operatorColumns, keepTypes bool, late *pendingSpectrum) (started bool) {
	if out.Width() != st.BytesTotal || st.BytesTotal == 0 || !a.Available(ragel.TrackRaw) || st.HasDecoded && !a.Available(ragel.TrackDecoded) || st.B64Len > 0 && !a.Available(ragel.TrackBase64) {
		return false
	}
	out.Ensure(ragel.EnsureSpectrumReq())
	in := rankInput{w: w, index: index, out: out, stats: st, acts: a, terms: out.Literals(ragel.TrackRaw), keep: keepTypes}
	p.open(r, &in, st.BytesTotal, false)
	var ans documentAnswers
	if !r.draft.context.empty() {
		ans = resolveDocumentAnswers(in.acts, p.flags, p.ids, r.draft.context, st.HasDecoded)
	}
	p.bind(r, &in, columns, ans)
	p.emit(r, &in, rankedEntropy(out, st), late)
	return true
}

func rankedEntropy(out ragel.RegionOutput, st *ragel.StreamStats) float64 {
	if h, ok := out.Facts().Entropy(); ok {
		return h
	}
	return shannonEntropyMasked(&st.Freq, &st.RawByteMask, st.BytesTotal)
}
