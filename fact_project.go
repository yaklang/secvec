package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/projector"
)

// fieldOrigin is independent of input lifetime. The raw envelope of a
// discontinuous value cannot be presented as a contiguous match.
type fieldOrigin struct {
	id         ragel.FlowIdentity
	start, end int
	view       ragel.GrammarView
}

// ProjectedField is a detached model input. Partial vectors may lack
// coordinates and cannot be passed to a complete-vector model.
type ProjectedField struct {
	Origin  FieldWitness
	Vector  PVec2x
	Partial bool
}

// ProjectionSink receives detached vectors as the plan commits fields.
type ProjectionSink interface{ AcceptProjection(ProjectedField) }

// ProjectionProgress records coverage for a sequence of detached inputs.
// Streaming callers should use FieldSession.Coverage for transport status.
type ProjectionProgress struct {
	fields, views, projected, shared, unavailable, partial int
	// Pending transport does not commit a complete semantic decision.
	status ragel.GrammarStatus
}

func (p ProjectionProgress) Incomplete() bool {
	return p.status != 0 || p.unavailable != 0 || p.partial != 0 || p.projected == 0
}

type fieldProjection struct {
	fold          *payloadFold
	keep          *payloadCapture
	profile       SensitivityProfile
	observe       func(FieldResult)
	actions       func(FieldActionFacts)
	orderedSignal *lexicalSignal
	argument      argumentEvidence
	cookies       cookieEvidence
	dst           ProjectionSink
	coverage      ProjectionProgress
}

func (p *fieldProjection) ObserveWholeActions() bool { return p.actions != nil }

func (p *fieldProjection) ColumnFold() ragel.ActionFold {
	if p.fold == nil {
		p.fold = new(payloadFold)
	}
	plan, _ := standaloneActions()
	return p.fold.bind(plan, p.profile, nil, p.keep)
}
func (p *fieldProjection) CommitField(o ragel.FlowOutput) {
	f := o.Facts()
	id := o.Identity()
	from := fieldOrigin{id: id, start: f.RawStart, end: f.RawEnd}
	c := &p.coverage
	c.fields++
	c.status |= f.Status
	item, hasItem := o.Item()
	var row projector.Projection
	state, constant := p.project(o, &f, &from, item, hasItem, &row)
	var sample ragel.GramSample
	var wideStatus ragel.GrammarStatus
	var haveSample bool
	if p.orderedSignal != nil {
		n, status, present := o.OrderedKeys(p.orderedSignal.keys.Index[:])
		if present && status == 0 {
			p.orderedSignal.keys.Count = n
		} else {
			p.orderedSignal.keys.Count = 0
		}
	}
	if p.observe != nil {
		sample, wideStatus, haveSample = o.IndexedGrams()
	}
	if p.actions != nil {
		if a, ok := o.Actions(); ok {
			source, subscribed := o.SourceActions()
			var generation uint64
			if k := p.keep; k != nil {
				k.output.ready = state == FieldReady && row.Complete() && (k.output.terminal.admitted || k.output.segment.ids != nil)
				generation, k.active, k.field = k.generation, true, o
				k.output.sample, k.output.sampled = sample, haveSample
			}
			p.actions(FieldActionFacts{View: o.ActionView(), retained: p.keep, generation: generation, Source: source, HasSource: subscribed, Identity: id, Role: o.SourceRole(), Start: f.RawStart, End: f.RawEnd, Actions: a, State: state, Missing: row.Missing})
			if p.keep != nil {
				p.keep.active = false
				p.keep.field = ragel.FlowOutput{}
			}
		}
	}
	switch state {
	case FieldReady, FieldPartial, FieldConstant:
		c.projected++
		if state == FieldPartial {
			c.partial++
		}
		if p.dst != nil {
			v := PVec2x(row.Vector)
			if constant != 0 {
				e, _ := protocolEntry(constant)
				v = e.prefix
			}
			p.dst.AcceptProjection(ProjectedField{Origin: from.witness(), Vector: v, Partial: state == FieldPartial})
		}
	default:
		c.unavailable++
	}
	if p.observe != nil {
		var wide projector.Wide
		if haveSample {
			wide = projector.NormalizeWide(sample)
		}
		a, _ := o.Actions()
		p.observe(FieldResult{Records: a.RecordStats(), Spelling: o.ActionSpelling(), wideStatus: wideStatus, wide: wide, Identity: id, Role: o.SourceRole(), Facts: f, View: from.view,
			Projection: row, State: state, constant: constant, Item: item, HasItem: hasItem,
			Shared: o.Alias(), SharedPrefix: o.SharedPrefix()})
	}
}

func (p *fieldProjection) project(o ragel.FlowOutput, f *ragel.FieldFacts, from *fieldOrigin, item ragel.ListEvent, hasItem bool, row *projector.Projection) (FieldState, int) {
	id, c := from.id, &p.coverage
	if id.Part == plans.FlowCookieValue || id.Part == plans.FlowCookieName && id.Bare {
		if !hasItem {
			return FieldIncomplete, 0
		}
		p.cookies.commit(item, *from)
	}
	switch id.Part {
	case ragel.FlowContent, plans.FlowCookieValue, plans.FlowQueryValue, plans.FlowFormValue:
		p.commitArgument(o, f, *from)
	}
	// A protocol constant must be an exact wire observation.
	_, active := o.Actions()
	if !active && f.Status == 0 && (id.Part == plans.FlowCookieValue || id.Part == plans.FlowHeaderValue) {
		if token, ok := o.Exact(ragel.RawView); ok && token != 0 {
			if _, found := protocolEntry(int(token)); found {
				c.views++
				return FieldConstant, int(token)
			}
		}
	}
	if id.Part != plans.FlowBody && f.Role == flowWire || f.Role == 0 {
		return FieldUnsubscribed, 0
	}
	if !o.Alias() && f.Derived.View != ragel.RawView {
		from.view = f.Derived.View
	}
	if f.Raw.Bytes > 0 && (id.Part == ragel.FlowContent || active && f.Status == 0) {
		if a, ok := o.Actions(); ok {
			c.views++
			if o.Alias() {
				c.shared++
			}
			if p.fold == nil {
				return FieldIncomplete, 0
			}
			*row = p.fold.main
			if row.Complete() {
				return FieldReady, 0
			}
			if a.Status() != 0 {
				return FieldIncomplete, 0
			}
			return FieldPartial, 0
		}
	}
	if f.Status != 0 {
		// Diagnostics retain the raw measurements of an incomplete spelling.
		// Never expose this row as a prediction.
		if p.orderedSignal != nil {
		n, status, present := o.OrderedKeys(p.orderedSignal.keys.Index[:])
		if present && status == 0 {
			p.orderedSignal.keys.Count = n
		} else {
			p.orderedSignal.keys.Count = 0
		}
	}
	if p.observe != nil {
			projector.Into(f, ragel.RawView, row)
		}
		return FieldIncomplete, 0
	}
	if o.Alias() {
		c.shared++
	}
	c.views++
	if f.Raw.Bytes == 0 {
		return FieldEmpty, 0
	}
	if !projector.Into(f, from.view, row) {
		return FieldUnsubscribed, 0
	}
	if !row.Complete() {
		return FieldPartial, 0
	}
	return FieldReady, 0
}

// CommitTerminal projects a committed standalone terminal. Incomplete
// input or a missing sink leaves an explicit gap and produces no vector.
func (p *ProjectionProgress) CommitTerminal(from FieldWitness, facts ragel.TerminalFacts, dst ProjectionSink) {
	p.fields++
	p.views++
	v, ok := ProjectTerminal(facts)
	if !ok || dst == nil {
		p.unavailable++
		return
	}
	p.projected++
	dst.AcceptProjection(ProjectedField{Origin: from, Vector: v})
}
