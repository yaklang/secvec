package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
)

// The interval's transport width can differ from its action spelling.
// Evidence and ranking own the physical offsets, histogram coordinates
// belong to the selected spelling.
type detectionColumn struct {
	summary   segmentSummary
	vector    PVec2x
	witness   segmentWitness
	operators operatorColumns
	canonical canonicalView
	missing   projector.Requirement
}

// No detector workspace or source is available here. A full detection
// also needs the record and its provenance when a strong primitive already
// determines the vector and another witness cannot raise a coordinate.
func (c *detectionColumn) project(p *payloadActions, a ragel.FlowActions, d segmentPolicy, initial ragel.ContextFlag, folds int, keepType bool) bool {
	st, act := a.Statistics(), a.Results()
	n := st.BytesTotal
	c.vector = PVec2x{}
	c.missing = 0
	c.canonical.syncFromStats(&st)
	in := p.inputs(&st, act)
	c.summary, _ = in.summarize(d.sp, initial, d.outer, a.Coordinates())
	c.summary.mathFoldCount = folds
	q := vectorFrame{frameInputs: frameInputs{profile: d.profile, whole: d.whole, segment: n, width: n, unclosed: d.unclosed, imbalance: d.imbalance}}
	q.scores, q.pairs = q.prepare(&in, &c.canonical, d.sp, &c.summary, d.outer, false, &c.operators)
	raw := a.Literals(ragel.TrackRaw)
	pi := primitiveInput{stats: &st, cv: &c.canonical, flags: &p.flags, regs: &p.regs, ids: &p.ids, independent: &p.independent, actions: act.Scalars(), docTerms: documentOperandsFrom(raw), keepTypeEvidence: keepType}
	c.witness = segmentWitness{ready: true, decodedReady: true}
	w := &c.witness
	if st.Narrowing.Count > 0 && !st.Narrowing.HasText {
		c.missing |= projector.NeedNarrowing
	}
	w.ghost, w.ghostOK = evaluateGhostNarrowing(st.Narrowing, false, true)
	if observedTerms(raw).vectorWitness(n, &st.RawTrim, &st.RawByteMask, act, ragel.TrackRaw, &p.flags, a, w) {
		c.missing |= projector.NeedPrimary
	}
	if !w.rawOK && st.HasDecoded && st.NormLen > 0 && !equivalentCaseFold(&st, n) && observedTerms(a.Literals(ragel.TrackDecoded)).vectorWitness(st.NormLen, &st.NormTrim, &st.NormByteMask, act, ragel.TrackDecoded, &p.flags, a, w) {
		c.missing |= projector.NeedNormalized
	}
	if d.retain != nil {
		d.retain.capture(&q, &pi, &c.summary, p.numbers, false)
		d.retain.witness = *w
		d.retain.detection = true
	}
	if q.coordinates(&pi, &p.slots, shannonEntropyMasked(&st.Freq, &st.RawByteMask, n), &c.summary, &c.vector, nil) {
		return false
	}
	if q.wantsWitness(&c.summary) {
		q.consumeWitness(w, &c.vector, &c.summary, &st)
	}
	doc := q.documentScores(&pi, &c.summary, &c.vector)
	if d.retain != nil {
		d.retain.document = doc
	}
	return q.finish(&pi, &p.slots, doc, &c.summary, &c.vector, nil)
}
