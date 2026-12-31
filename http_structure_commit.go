//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// A structure declaration selects a variant of the existing plan before
// framing. Both variants dispatch exactly the same field occurrences.
func (w *HTTPRegionWorkspace) bindRequest() error {
	h := w.structure
	if h == nil {
		return w.session.resetHTTPPtr(plans.FlowRequest, 0, w.emitFn)
	}
	h.begin()
	if s := w.semantic; s != nil {
		s.names = s.names[:0]
	}
	ss := &w.session.session
	err := ss.bindPtr(func() (*ragel.FlowPlan, error) { return h.plan, nil }, plans.FlowRequest, 0, w.emitFn)
	if err == nil {
		ss.consumer.structure = h.load
	}
	return err
}

func (h *httpStructures) acceptSyntax(out ragel.FlowOutput) {
	h.present = out.BoundSyntax(&h.facts, &h.readings, &h.suffix)
	if h.present && out.Identity().Part == plans.FlowCookieValue && !h.options.CookiePercent {
		var view ragel.SyntaxSummary
		// A parsed, linked argument owns its own field track. Incidental
		// text remains wire text even when the transform would succeed.
		if h.facts.Field.Summary.Read(&view) == nil || view.Languages&ragel.SyntaxSQL == 0 ||
			view.SQL.Clauses < 2 && view.SQL.Projections == 0 && view.SQL.LinkedClauses == 0 {
			h.present = h.facts.SelectOriginal(&h.readings)
		}
	}
}

// Project a borrowed observation before its slot may be reused. No
// projection for an unobserved part survives to the following field.
func (w *HTTPRegionWorkspace) projectStructure(index int, loc ParamLocation, width int) {
	h := w.structure
	h.index = -1
	h.stats.Admitted++
	m := &w.views.fields[index]
	if !h.present || m.privateSyntax {
		if !m.fastScalar {
			h.stats.Deferred++
		}
		return
	}
	opt := &h.options
	if opt.MaxFields > 0 && h.enabled >= opt.MaxFields || opt.MaxBytes > 0 && width > opt.MaxBytes-h.used {
		h.stats.BudgetSkipped++
		return
	}
	h.enabled++
	h.used += width
	if h.current == nil {
		h.current = new(StructureProjection)
	}
	f := StructureFacts{
		syntax: h.facts, readings: h.readings,
		domain: structureDomain{field: true, index: index, location: loc, depth: int(m.depth),
			container: m.container, name: m.identifier || m.component == httpNameOnly,
			pair: m.component == httpPair, file: m.filename, formPlus: m.formPlus,
			partial:           m.broken || m.conflict || m.overflow || m.truncated,
			cookieHypothesis:  loc == LocCookie && m.argument == 0 && opt.CookiePercent,
			privateAttributes: !opt.Track.HTMLAttributes},
	}
	p := h.current
	if !f.projectWith(&h.buffers.input, p) {
		h.stats.Deferred++
		return
	}
	h.index = index
	h.replay.current = f.domain
	h.stats.Observed++
	for i, x := range p.Vector {
		h.global[i] = max(h.global[i], x)
	}
	for i, tr := range p.Tracks {
		h.stats.Bytes[i] += tr.Bytes
		h.stats.Processed[i] += uint64(tr.Processed)
	}
	if p.Limited() {
		h.stats.Limited++
	}
	if p.FieldErrorAt >= 0 {
		h.stats.FieldErrors++
	}
	if p.MapLimited {
		h.stats.MapLimits++
	}
	if h.facts.Shared {
		h.stats.SharedFields++
	}
	inner := &p.Inner
	if inner.Tracks[StructureRaw].Present {
		h.innerStats.Observed++
		if tr := inner.Tracks[inner.Primary]; tr.Regions > 0 {
			h.innerStats.WithRegions++
			if tr.Matched > 0 {
				h.innerStats.Matched++
			}
		}
		if inner.Limited() {
			h.innerStats.Limited++
		}
		for i, x := range inner.Vector {
			h.inner[i] = max(h.inner[i], x)
		}
	}
	if visit := opt.Visit; visit != nil {
		visit(index, *p)
	}
	if visit := opt.VisitFacts; visit != nil {
		visit(index, f)
	}
	if visit := opt.VisitInterpretation; visit != nil {
		visitInterpretations(h.buffers.viewStorage(), &h.readings, p.FieldEncoding, p.FieldIsHypothesis(), func(v Interpretation, _ *ragel.FieldGrams) { visit(index, v) })
	}
}

func (w *HTTPRegionWorkspace) retainStructure(slot, index int, identifier bool) {
	h := w.structure
	h.retain(slot, index, identifier)
	s := w.semantic
	if s == nil {
		return
	}
	s.facts, s.readings, s.suffix = h.facts, h.readings, h.suffix
	scanned := h.index == index
	if identifier {
		for len(s.names) <= slot {
			s.names = append(s.names, semanticSyntax{})
		}
		s.names[slot], _ = semanticFieldSyntax(w, index, scanned)
	} else {
		s.capture(w, slot, index, scanned)
	}
}
