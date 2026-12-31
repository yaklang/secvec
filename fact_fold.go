package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
)

// One fold belongs to exactly one active binding. The engine commits
// partitions before exposing the field. No consumer can enumerate input
// ranges, start a scan or ask for an interval after column close.
type payloadFold struct {
	stats   ragel.StreamStats
	plan    *payloadActions
	profile SensitivityProfile
	detail  *documentProjection
	keep    *payloadCapture

	main   *projector.Projection
	alt    projector.Projection
	column ragel.ActionColumn
	multi  bool
	single segmentSeed
	window ragel.WindowRequest
	doc    *documentFold
	result *PVec2x
	need   projector.Requirement
}

func (r *payloadFold) bind(plan *payloadActions, profile SensitivityProfile, detail *documentProjection, keep *payloadCapture, out *projector.Projection) *payloadFold {
	r.main = out
	r.plan, r.profile, r.detail, r.keep = plan, profile, detail, keep
	return r
}

func (r *payloadFold) OpenColumn(h ragel.ActionColumn) bool {
	r.column, r.multi, r.need = h, false, 0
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
		return true
	}
	st := &r.stats
	if !a.CopyStatistics(st) {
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
			return false
		}
	}
	part, _ := parts.At(0)
	if part.Start != 0 || part.End != n {
		r.need = projector.NeedSegment
		return false
	}
	sp := partSpan(part)
	in := p.inputs(st, act)
	d := segmentPolicy{sp: sp, whole: n, unclosed: parts.Unclosed, imbalance: parts.Imbalance, outer: in.outerJSON(ragel.TrackRaw), focus: true, profile: profile, detail: detail}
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
		r.need = p.finishMeasured(&r.single, a, st, act, 0, r.result)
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

func (r *payloadFold) CloseColumn(state ragel.GrammarStatus) {
	if state != 0 {
		r.need |= projector.NeedBudget
	}
	if r.multi {
		if r.need == 0 {
			*r.result, r.need = r.doc.finish()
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
	if !h.Alternate && r.keep != nil {
		out := &r.keep.output
		out.ready = dst.Complete() && (out.terminal.admitted || out.segment.ids != nil)
	}
	r.result = nil
	r.column = ragel.ActionColumn{}
	r.single.policy = segmentPolicy{}
}
