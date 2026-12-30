//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// The physical source is projected once. A logical run retains only the
// detached relation and scalar health indicators, never a scan lane.
// The origin grants identity comparison within the current message.
type fieldReceipt struct {
	layout      fieldLayout
	escape      bool
	origin      ragel.FieldOrigin
	health      ragel.RegionHealth
	activity    ragel.RegionActivity
	relation    ragel.ViewRelation
	width       int
	hasRelation bool
}

func (r *fieldReceipt) bind(o ragel.RegionOutput, trace bool) {
	meta := o.Meta()
	facts := o.Facts()
	r.width = meta.Width
	r.origin = meta.Origin
	r.health = meta.Health
	r.hasRelation = false
	if r.anomalous() {
		r.layout.bind(o)
	}
	r.escape = false
	if r.health.InvalidDecoded && !r.health.InvalidRaw && r.health.Percent {
		escaped, known := o.Literals(ragel.TrackRaw).Context(fieldplan.WireEscape())
		r.escape = !known || escaped
	}
	if r.health.Decoded || r.health.Percent {
		r.relation, r.hasRelation = facts.Relation()
	}
	if trace {
		r.activity = facts.Activity()
	}
}

func (h *fieldReceipt) anomalous() bool {
	v := &h.health
	return v.Control || v.InvalidRaw || v.InvalidDecoded || v.DecodedControl != 0
}

func (w *HTTPRegionWorkspace) bindSyntax(o ragel.RegionOutput) {
	facts := o.Facts()
	if s := w.semantic; s != nil {
		facts.ReadSyntax(&s.facts)
		s.readings = ragel.Interpretations{}
		s.suffix = ragel.Interpretations{}
		m := &w.views.fields[o.Index()]
		if !m.privateSyntax {
			if m.semanticValue() {
				facts.ReadInterpretations(&s.readings, false)
			}
			if s.values != nil && m.component == httpPair {
				facts.ReadInterpretations(&s.suffix, true)
			}
		}
	} else if h := w.structure; h != nil {
		if facts.ReadSyntax(&h.facts) && (h.replay.active || h.options.VisitInterpretation != nil || h.options.VisitFacts != nil) {
			facts.ReadInterpretations(&h.readings, false)
		}
	}
}

// Record the relation and exact scope before the first possible early
// return or rank decision. No raw value or decoder is needed here.
func (w *HTTPRegionWorkspace) registerField(i int) {
	r := &w.receipt
	if w.execution != nil {
		w.traceActivity(i, r.activity)
	}
	m := &w.views.fields[i]
	if r.hasRelation {
		m.capture(r.relation)
	}
	if w.context.screen && r.width == r.health.Width &&
		(r.health.URLBytes > 0 && (w.frame.batch.slots[i].loc == LocQuery || m.container == httpForm) ||
			m.container == httpJSON && r.health.Percent) {
		w.fieldViews(m).origin = r.origin
	}
	if w.context.screen && r.anomalous() &&
		(!w.values.blockPass || !w.values.hardAnomaly || w.values.letterIndex != 0 || w.values.markerIndex != 0) {
		w.recordAnomalousField(i)
	}
	if r.width > w.decodeLimit() || r.health.ContainerStatus&ragel.Overflow != 0 {
		m.truncated = true
		w.frame.batch.stats.mark(HTTPFieldDecodeLimit)
	}
	if w.structure != nil && w.semantic == nil {
		w.observeStructure(i)
	}
}

func (w *HTTPRegionWorkspace) recordAnomalousField(i int) {
	h := &w.receipt.health
	f := &w.frame.batch.slots[i]
	meta := &w.views.fields[i]
	var allowed uint64
	if f.loc == LocBody || f.loc == LocQuery || f.loc == LocCookie || f.loc == LocHeader && !meta.hasNameUse(f.name, useReserved) {
		allowed = 1<<'\t' | 1<<'\n' | 1<<'\r'
	}
	strictPct := f.loc == LocQuery || f.loc == LocBody && meta.container == httpForm
	invalid := h.InvalidDecoded && (strictPct || h.InvalidRaw || w.receipt.escape)
	if h.Control || h.InvalidRaw || invalid || h.DecodedControl&^allowed != 0 {
		w.values.hardAnomaly = true
	}
	prev := w.values.markerIndex
	w.values.markerIndex = 0
	if f.loc == LocBody && (!w.values.blockPass || prev != 0) {
		terminal := 0
		if !w.values.blockPass {
			terminal = int(w.budget.markerBytes)
		}
		w.values.markerIndex = w.receipt.layout.marker(i, prev, terminal, len(f.value), meta)
	}
	w.context.settings.layoutOnly = w.context.settings.body == i+1 && !w.values.blockPass
	w.values.letterIndex = 0
	if !w.values.blockPass && !h.NormValid && (meta.escapedLetters || meta.argument == ragel.SyntaxJSON) {
		w.values.letterIndex = i + 1
	}
	w.values.blockPass = true
}
