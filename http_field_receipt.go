//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// The physical source is projected once. A logical run retains only the
// detached relation and scalar health indicators, never a scan lane.
// The origin grants identity comparison within the current message.
type fieldReceipt struct {
	origin      ragel.FieldOrigin
	health      ragel.RegionHealth
	activity    ragel.RegionActivity
	relation    ragel.ViewRelation
	width       int
	hasRelation bool
}

func (r *fieldReceipt) bind(o ragel.RegionOutput, trace bool) {
	r.width = o.Width()
	r.origin = o.Origin()
	r.health, _ = o.Health()
	r.hasRelation = false
	if r.health.Decoded || r.health.Percent {
		r.relation, r.hasRelation = o.Relation()
	}
	if trace {
		r.activity = o.Activity()
	}
}

func (h *fieldReceipt) anomalous() bool {
	v := &h.health
	return v.Control || v.InvalidRaw || v.InvalidDecoded || v.DecodedControl != 0
}

// Record the relation and exact scope before the first possible early
// return or rank decision. No raw value or decoder is needed here.
func (w *HTTPRegionWorkspace) bindSyntax(o ragel.RegionOutput) {
	if s := w.semantic; s != nil {
		o.ReadSyntax(&s.facts)
		s.readings = ragel.Interpretations{}
		s.suffix = ragel.Interpretations{}
		m := &w.views.fields[o.Index()]
		if !m.privateSyntax {
			if m.semanticValue() {
				o.ReadInterpretations(&s.readings, false)
			}
			if s.values != nil && m.component == httpPair {
				o.ReadInterpretations(&s.suffix, true)
			}
		}
	} else if h := w.structure; h != nil {
		if o.ReadSyntax(&h.facts) && h.options.VisitInterpretation != nil {
			o.ReadInterpretations(&h.readings, false)
		}
	}
}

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
	if r.width > w.decodeLimit() {
		m.truncated = true
		w.frame.batch.stats.mark(HTTPFieldDecodeLimit)
	}
	if w.structure != nil && w.semantic == nil {
		w.observeStructure(i)
	}
}

// Only exceptional spellings still require the specialized layout proofs.
func (w *HTTPRegionWorkspace) finishFieldSubscriptions(i int, sc *ragel.Scratch) {
	if w.context.screen && w.receipt.anomalous() &&
		(!w.values.blockPass || !w.values.hardAnomaly || w.values.letterIndex != 0 || w.values.markerIndex != 0) {
		w.recordAnomalousField(i, sc)
	}
}

func (w *HTTPRegionWorkspace) recordAnomalousField(i int, sc *ragel.Scratch) {
	h := &w.receipt.health
	f := &w.frame.batch.slots[i]
	meta := &w.views.fields[i]
	var allowed uint64
	if f.loc == LocBody || f.loc == LocQuery || f.loc == LocCookie || f.loc == LocHeader && !reservedHTTPKey([]byte(f.name)) {
		allowed = 1<<'\t' | 1<<'\n' | 1<<'\r'
	}
	strictPct := f.loc == LocQuery || f.loc == LocBody && meta.container == httpForm
	invalid := h.InvalidDecoded && (strictPct || h.InvalidRaw || hasNonLiteralPercentHexEscape(w.frame.batch.rawSlices[i]))
	if h.Control || h.InvalidRaw || invalid || h.DecodedControl&^allowed != 0 {
		w.values.hardAnomaly = true
	}
	w.values.markerIndex = w.markerCandidate(i, sc)
	w.context.settings.layoutOnly = w.context.settings.body == i+1 && !w.values.blockPass
	w.values.letterIndex = 0
	if !w.values.blockPass && !sc.Stats.NormValidUTF8 && (meta.escapedLetters || meta.argument == ragel.SyntaxJSON) {
		w.values.letterIndex = i + 1
	}
	w.values.blockPass = true
}
