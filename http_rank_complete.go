//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// rankPlan holds the declaration identifiers required for the entire
// payload prefix. Runtime inputs are completed read-only region facts.
type rankPlan struct {
	flags       *payloadFlagIDs
	slots       *payloadSlotIDs
	regs        *payloadRegIDs
	ids         *payloadChainIDs
	independent *[ragel.FlagWords]uint64
	count       int
}

// Enforce the same gates used by the auxiliary projectors. An undecided
// question must be resolved before this input can be ranked.
func (p rankPlan) auxiliary(st *ragel.StreamStats, a ragel.ActionFacts) bool {
	if mayHaveGhostBits(st.RawByteMask) ||
		possibleRankClassical(st.BytesTotal, &st.RawTrim, &st.RawByteMask, classicalExclusions(a, ragel.TrackRaw, p.flags)) ||
		possibleRankDocument(st.BytesTotal, st.Spaces, &st.RawTrim, &st.RawByteMask) {
		return true
	}
	if !st.HasDecoded || st.NormLen == 0 {
		return false
	}
	return possibleRankClassical(st.NormLen, &st.NormTrim, &st.NormByteMask, classicalExclusions(a, ragel.TrackDecoded, p.flags)) ||
		st.URLEncBytes >= 3 && possibleRankDocument(st.NormLen, st.NormSpaces, &st.NormTrim, &st.NormByteMask)
}

func (p rankPlan) project(r *rankedProjection, out ragel.RegionOutput, st *ragel.StreamStats, columns *operatorColumns, keepTypes bool, late *pendingSpectrum) bool {
	a := out.Actions()
	if !a.Available(ragel.TrackRaw) || st.HasDecoded && !a.Available(ragel.TrackDecoded) || st.B64Len > 0 && !a.Available(ragel.TrackBase64) || p.auxiliary(st, a) {
		return false
	}
	n := st.BytesTotal
	sp := SegmentSpan{End: n, Kind: SegKindPlain}
	in := chainInput{genreInput{st, a, p.flags, p.slots}, p.ids, p.regs, p.count}
	sum := &r.summary
	_, needs := in.prepareSummary(n, sp, 0, false, sum)
	if !needs.empty() {
		return false
	}
	if !sum.zeroChainHits {
		in.finishSummary(n, 0, out.Coordinates(), documentAnswers{}, sum)
	}
	r.view.syncFromStats(st)
	r.value = PVec2x{}
	r.witness = segmentWitness{}
	q := vectorFrame{projection: fullProjection, profile: SensitivityBalanced, whole: n, segment: n, width: n, unclosed: st.LexUnclosedQuote, imbalance: st.LexBracketImb}
	q.prepare(&in, &r.view, sp, sum, false, false, columns)
	pi := primitiveInput{stats: st, cv: &r.view, flags: p.flags, regs: p.regs, ids: p.ids, independent: p.independent, keepTypeEvidence: keepTypes, actions: a, rawTerms: out.Literals(ragel.TrackRaw)}
	if q.coordinates(&pi, p.slots, rankedEntropy(out, st), sum, &r.value, late) {
		r.witness.ready, r.witness.decodedReady = true, true
	} else {
		if q.wantsWitness(sum) {
			r.witness.ready = true
			r.witness.decodedReady = equivalentCaseFold(st, n) || q.decoded
		}
		var doc documentScores
		if q.wantsDocument(sum) && q.act.cleanSystemd && q.mayUseConfig(p.ids, &r.value) {
			doc.log = .94
		}
		q.finish(&pi, p.slots, doc, sum, &r.value, late)
	}
	finalizeSingleSegmentGenre(&r.value, sum, SensitivityBalanced)
	return true
}

func rankedEntropy(out ragel.RegionOutput, st *ragel.StreamStats) float64 {
	if h, ok := out.Entropy(); ok {
		return h
	}
	return shannonEntropyMasked(&st.Freq, &st.RawByteMask, st.BytesTotal)
}
