package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
)

// coordinateIDs is immutable and has no back-reference to a program,
// parser or workspace. All records from a declaration share these IDs.
type coordinateIDs struct {
	chains      payloadChainIDs
	independent [ragel.FlagWords]uint64
	flags       payloadFlagIDs
	regs        payloadRegIDs
	slots       payloadSlotIDs
}

// A selected local span may have a different coordinate frame, canonical
// context and distribution than its outer interval. Keep those facts apart.
type coordinateFacts struct {
	ids              *coordinateIDs
	shapes           shapeOperands
	frame            frameInputs
	columns          operatorColumns
	actions          ragel.ScalarSnapshot
	terms            documentOperands
	stats            ragel.StreamStats
	canonical        canonicalView
	summary          segmentSummary
	witness          segmentWitness
	document         documentScores
	focus            bool
	detection        bool
	keepTypeEvidence bool
}

func (f *coordinateFacts) capture(q *vectorFrame, in *primitiveInput, sum *segmentSummary, ids *coordinateIDs, focus bool) {
	f.ids, f.frame, f.focus = ids, q.frameInputs, focus
	f.detection = false
	f.keepTypeEvidence = in.keepTypeEvidence
	f.columns.scores, f.columns.pairs = *q.scores, *q.pairs
	f.stats, f.canonical, f.summary = *in.stats, *in.cv, *sum
	// Freeze the two reductions, never the declaration or its lookup tables.
	in.shapes = shapeOperands{in.shape(ragel.TrackRaw), in.shape(ragel.TrackDecoded)}
	in.forms = nil
	f.shapes = in.shapes
	f.actions, f.terms = in.actions.Freeze(), in.docTerms
	f.witness, f.document = segmentWitness{}, documentScores{}
}

// project uses the same coordinate arithmetic as immediate delivery. In
// particular the witness conditions are evaluated on freshly computed
// primitives. The summary and witness are local copies for repeated use.
func (f *coordinateFacts) project() (v PVec2x, ok bool) {
	k := f.ids
	if k == nil || f.stats.BytesTotal == 0 || f.stats.BytesTotal != f.frame.width {
		return v, false
	}
	q := vectorFrame{frameInputs: f.frame, scores: &f.columns.scores, pairs: &f.columns.pairs}
	in := primitiveInput{shapes: f.shapes, stats: &f.stats, cv: &f.canonical, flags: &k.flags, ids: &k.chains, regs: &k.regs, independent: &k.independent, actions: f.actions.Scalars(), docTerms: f.terms, keepTypeEvidence: f.keepTypeEvidence}
	sum := f.summary
	h := shannonEntropyMasked(&f.stats.Freq, &f.stats.RawByteMask, q.width)
	if !q.coordinates(&in, &k.slots, h, &sum, &v, nil) {
		if q.wantsWitness(&sum) {
			w := f.witness
			q.consumeWitness(&w, &v, &sum, &f.stats)
		}
		q.finish(&in, &k.slots, f.document, &sum, &v, nil)
	}
	if f.detection {
		applySegmentFolds(&v, sum.mathFoldCount)
	}
	if f.focus || f.detection {
		finalizeSingleSegmentGenre(&v, &sum, q.profile)
	}
	return v, true
}

// PayloadObservation owns the selected model evidence, including the
// unnormalized wide sample. It retains no spelling, completed vector,
// cursor or reader. An observation may be copied and projected concurrently.
type PayloadObservation struct {
	segment    coordinateFacts
	terminal   terminal
	adjust     documentAdjustment
	sample     ragel.GramSample
	sampled    bool
	start, end int
	spelling   ragel.ActionSpelling
	ready      bool
}

type documentCandidates struct {
	typical, compact, current coordinateFacts
	best                      [4]coordinateFacts
}
type payloadCapture struct {
	output     PayloadObservation
	field      ragel.FlowOutput
	candidates *documentCandidates
	generation uint64
	active     bool
}

// Capture copies facts from an ObserveActions delivery of a session started
// with ResetPayloadFacts or ResetTextFacts. An expired, partial or
// unsubscribed delivery clears o.
func (o *PayloadObservation) Capture(f FieldActionFacts) bool {
	if o == nil {
		return false
	}
	src := f.retained
	if src == nil || !src.active || f.generation != src.generation || !src.output.ready {
		*o = PayloadObservation{}
		return false
	}
	*o = src.output
	return true
}

// Origin reports the entire physical field and the model spelling policy.
func (o *PayloadObservation) Origin() (start, end int, spelling ragel.ActionSpelling, ok bool) {
	if o == nil || !o.ready {
		return
	}
	return o.start, o.end, o.spelling, true
}

// Vector reconstructs a standalone model row from the selected observations.
func (o *PayloadObservation) Vector() (PVec2x, bool) {
	if o == nil || !o.ready {
		return PVec2x{}, false
	}
	if o.terminal.admitted {
		return o.terminal.project(false), true
	}
	v, ok := o.segment.project()
	if !ok {
		return PVec2x{}, false
	}
	o.adjust.apply(&v)
	return v, true
}
func (o *PayloadObservation) Vector64() (PVec, bool) {
	v, ok := o.Vector()
	return v.ToPVec(), ok
}
func (o *PayloadObservation) Vector4x() (out PVec4x, ok bool) {
	if o == nil || !o.sampled {
		return
	}
	wide := projector.NormalizeWide(o.sample)
	if !wide.Available {
		return
	}
	v, ok := o.Vector()
	if !ok {
		return
	}
	copy(out[:], v[:])
	copy(out[Dim4xWideSketchStart:], wide.Vector[:])
	return out, true
}
