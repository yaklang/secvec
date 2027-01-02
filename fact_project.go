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
	hasWide       bool
	hasActMeta    bool
	refocus       bool
	profile       SensitivityProfile
	observe       func(FieldResult)
	observePtr    func(*FieldResult)
	fast          fastFieldHook
	actions       func(FieldActionFacts)
	orderedSignal *lexicalSignal
	argument      argumentEvidence
	cookies       cookieEvidence
	dst           ProjectionSink
	coverage      ProjectionProgress
	res           FieldResult
}

func (p *fieldProjection) ObserveWholeActions() bool { return p.actions != nil }

const hardFieldGap = ragel.Pending | ragel.Partial | ragel.Overflow | ragel.Truncated

// SkipFieldActions may only elide an action whose complete value is
// determined by the committed spelling. Never infer measured zeros from
// the absence of triggers. Independent subscriptions still need actions.
func (p *fieldProjection) SkipFieldActions(o ragel.FlowOutput) bool {
	if p.actions != nil || p.orderedSignal != nil || p.keep != nil {
		return false
	}
	id := o.Identity()
	if id.Part == ragel.FlowContent {
		return false
	}
	f, _ := o.FactsPtr()
	if f == nil || id.Discontinuous {
		return false
	}
	if f.Status != 0 {
		if f.Status&hardFieldGap != 0 && p.observePtr != nil && p.observe == nil {
			switch id.Part {
			case plans.FlowQueryName, plans.FlowQueryValue,
				plans.FlowCookieName, plans.FlowCookieValue,
				plans.FlowFormName, plans.FlowFormValue,
				plans.FlowJSONName, plans.FlowJSONString, plans.FlowJSONLiteral:
				return true
			case plans.FlowHeaderValue:
				if id.Property.Role != plans.HeaderContentType && id.Property.Role != plans.HeaderForwardedPrefix {
					return true
				}
			}
		}
		return false
	}
	if f.Raw.Bytes == 0 {
		return true
	}
	if exactProtocol(o, id.Part) != 0 {
		return true
	}
	if p.observePtr != nil && p.observe == nil && id.Part == plans.FlowHeaderValue &&
		isDroppedTransportHeaderRole(id.Property.Role) &&
		f.Raw.Bytes <= 64 && f.Raw.Mask[0]&^(uint64(0x3ff)<<'0') == 0 && (f.Raw.Mask[1]|f.Raw.Mask[2]|f.Raw.Mask[3]) == 0 {
		return true
	}
	if p.observePtr != nil && p.observe == nil && p.fast.skipOverBudget(id, f, o) {
		return true
	}
	v := &f.Raw
	if !o.Alias() && f.Derived.View != ragel.RawView {
		v = &f.Derived
	}
	if v.View != o.ActionView() || v.Status != 0 || v.Transform != 0 || !v.HasTerminal ||
		v.Bytes > maxPendingScalar || !v.Surface.Committed || v.Terminal.Rollup.Width != v.Bytes {
		return false
	}
	h := o.ActionSpelling()
	a, active := o.Actions()
	if !active || a.Status() != 0 || h.Reduced || h.Sampled || h.Width != v.Bytes {
		return false
	}
	if p.observePtr != nil && p.observe == nil {
		return projector.TextTerminal(v)
	}
	_, admitted := projector.ClassifyTerminal(&v.Terminal)
	return admitted
}

func exactProtocol(o ragel.FlowOutput, part ragel.FlowPart) int {
	if part == plans.FlowCookieValue || part == plans.FlowHeaderValue {
		if tok, ok := o.Exact(ragel.RawView); ok && tok != 0 {
			if _, found := protocolEntry(int(tok)); found {
				return int(tok)
			}
		}
	}
	return 0
}

func (p *fieldProjection) ColumnFold() ragel.ActionFold {
	if p.fold == nil {
		p.fold = new(payloadFold)
	}
	det := p.observePtr != nil && p.observe == nil
	var plan *payloadActions
	if det {
		plan, _ = httpPayloadActions()
	} else {
		plan, _ = standaloneActions()
	}
	delaySketch := det && p.actions == nil && p.keep == nil && p.dst == nil && p.fast.canDelayLiveSketch()
	f := p.fold.bind(plan, p.profile, nil, p.keep, &p.res.Projection, det, delaySketch)
	f.refocus = p.refocus
	return f
}
func (p *fieldProjection) CommitField(o ragel.FlowOutput) {
	res := &p.res
	var f *ragel.FieldFacts
	var fRole ragel.Role
	if p.observe != nil {
		res.Facts = o.Facts()
		f = &res.Facts
		fRole = f.Role
		res.factsRef = nil
	} else {
		f, fRole = o.FactsPtr()
		if f == nil {
			res.Facts = ragel.FieldFacts{Status: ragel.Invalid}
			f = &res.Facts
		}
		res.factsRef = f
	}
	id := o.Identity()
	from := fieldOrigin{id: id, start: f.RawStart, end: f.RawEnd}
	c := &p.coverage
	c.fields++
	c.status |= f.Status
	if p.observePtr == nil || id.Part == plans.FlowCookieValue || id.Part == plans.FlowCookieName && id.Bare {
		if o.CopyItem(&res.Item) {
			res.HasItem = true
		} else if res.HasItem {
			res.Item = ragel.ListEvent{}
			res.HasItem = false
		}
	} else if res.HasItem {
		res.HasItem = false
	}
	state, constant := p.project(o, f, fRole, &from, &res.Projection)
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
	wantObs := p.observe != nil || p.observePtr != nil
	if p.observe != nil || p.actions != nil {
		sample, wideStatus, haveSample = o.IndexedGrams()
	}
	if p.actions != nil {
		if a, ok := o.Actions(); ok {
			source, subscribed := o.SourceActions()
			var generation uint64
			if k := p.keep; k != nil {
				k.output.ready = state == FieldReady && res.Projection.Complete() && (k.output.terminal.admitted || k.output.segment.ids != nil)
				generation, k.active, k.field = k.generation, true, o
				k.output.sample, k.output.sampled = sample, haveSample
			}
			p.actions(FieldActionFacts{View: o.ActionView(), retained: p.keep, generation: generation, Source: source, HasSource: subscribed, Identity: id, Role: o.SourceRole(), Start: f.RawStart, End: f.RawEnd, Actions: a, State: state, Missing: res.Projection.Missing})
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
			v := PVec2x(res.Projection.Vector)
			if constant != 0 {
				e, _ := protocolEntry(constant)
				v = e.prefix
			}
			p.dst.AcceptProjection(ProjectedField{Origin: from.witness(), Vector: v, Partial: state == FieldPartial})
		}
	default:
		c.unavailable++
	}
	if wantObs {
		if p.observe != nil {
			if haveSample {
				res.wide = projector.NormalizeWide(sample)
				res.wideStatus = wideStatus
				p.hasWide = true
			} else if p.hasWide {
				res.wide = projector.Wide{}
				res.wideStatus = 0
				p.hasWide = false
			}
			if a, ok := o.Actions(); ok {
				res.Records = a.RecordStats()
				res.Spelling = o.ActionSpelling()
				p.hasActMeta = true
			} else if p.hasActMeta {
				res.Records = ragel.RecordStats{}
				res.Spelling = ragel.ActionSpelling{}
				p.hasActMeta = false
			}
		}
		if p.observePtr != nil && p.observe == nil {
			if id.Part == plans.FlowMethod || id.Part == plans.FlowStatusCode {
				res.Exact, _ = o.Exact(ragel.RawView)
			} else {
				res.Exact = 0
			}
			res.Identity = id
			if id.Part == plans.FlowJSONString || id.Part == plans.FlowJSONLiteral {
				res.KeyStart, res.KeyEnd, _ = o.ScopedKey()
			} else {
				res.KeyStart, res.KeyEnd = 0, 0
			}
			res.Role = o.SourceRole()
			res.View = from.view
			res.State = state
			res.constant = constant
			res.Shared = o.Alias()
			res.SharedPrefix = 0
			if p.fold != nil && state == FieldReady && p.fold.pendingSketch.Width() > 0 {
				res.deferredSketch = p.fold.pendingSketch
				p.fold.pendingSketch = ragel.DeferredSketch12{}
			} else {
				res.deferredSketch = ragel.DeferredSketch12{}
			}
			if p.fold != nil && (p.fold.measuredAction || id.Part == plans.FlowPartHeader || id.Part == plans.FlowPartData ||
				id.Part == plans.FlowTarget ||
				(id.Part == plans.FlowHeaderValue && (id.Property.Role == plans.HeaderUserAgent || id.Property.Role == plans.HeaderReferer))) {
				if a, ok := o.Actions(); ok && a.Status() == 0 {
					if p.fold.measuredAction || id.Part == plans.FlowTarget {
						if stPtr, okSt := a.StatisticsPtr(); okSt {
							res.liveStats = stPtr
						}
					}
					if p.fold.measuredAction && p.fold.hasSingleSummary {
						res.liveSummary = &p.fold.single.sum
					}
					res.liveAct = a.Results()
				}
				p.fold.measuredAction = false
			}
			p.observePtr(res)
			res.liveStats = nil
			res.liveAct = ragel.ActionFacts{}
			res.liveSummary = nil
		} else {
			res.Exact, _ = o.Exact(ragel.RawView)
			res.Identity = id
			res.KeyStart, res.KeyEnd, _ = o.ScopedKey()
			res.Role = o.SourceRole()
			res.View = from.view
			res.State = state
			res.constant = constant
			res.Shared = o.Alias()
			res.SharedPrefix = o.SharedPrefix()
			if p.observePtr != nil {
				p.observePtr(res)
			} else {
				if state != FieldReady && state != FieldPartial && state != FieldIncomplete {
					res.Projection = projector.Projection{}
				}
				p.observe(*res)
			}
		}
	}
}

func (p *fieldProjection) project(o ragel.FlowOutput, f *ragel.FieldFacts, role ragel.Role, from *fieldOrigin, row *projector.Projection) (FieldState, int) {
	id, c := from.id, &p.coverage
	if p.observePtr != nil {
		if (id.Part == plans.FlowCookieValue || id.Part == plans.FlowCookieName && id.Bare) && !o.HasItem() {
			*row = projector.Projection{Missing: projector.NeedAction}
			return FieldIncomplete, 0
		}
	} else {
		if id.Part == plans.FlowCookieValue || id.Part == plans.FlowCookieName && id.Bare {
			if !p.res.HasItem {
				*row = projector.Projection{Missing: projector.NeedAction}
				return FieldIncomplete, 0
			}
			p.cookies.commit(&p.res.Item, *from)
		}
		switch id.Part {
		case ragel.FlowContent, plans.FlowCookieValue, plans.FlowQueryValue, plans.FlowFormValue:
			p.commitArgument(o, f, *from)
		}
	}
	// Observing the actions of an exact protocol constant must not change
	// its state, role or eligibility for ranking.
	action, active := o.Actions()
	if f.Status == 0 && !id.Discontinuous && (!active || action.Status() == 0) {
		if token := exactProtocol(o, id.Part); token != 0 {
			c.views++
			return FieldConstant, token
		}
	}
	if (id.Part != plans.FlowBody && role == flowWire) || role == 0 {
		return FieldUnsubscribed, 0
	}
	if !o.Alias() && f.Derived.View != ragel.RawView {
		from.view = f.Derived.View
	}
	if f.Raw.Bytes > 0 && (id.Part == ragel.FlowContent || active && f.Status&hardFieldGap == 0) {
		if a, ok := o.Actions(); ok {
			c.views++
			if o.Alias() {
				c.shared++
			}
			if p.fold == nil || p.fold.main != row {
				*row = projector.Projection{Missing: projector.NeedAction}
				return FieldIncomplete, 0
			}
			if row.Complete() {
				return FieldReady, 0
			}
			if a.Status()&hardFieldGap != 0 {
				return FieldIncomplete, 0
			}
			return FieldPartial, 0
		}
	}
	if f.Status&hardFieldGap != 0 {
		// Diagnostics retain the raw measurements of an incomplete spelling.
		// Never expose this row as a prediction.
		if p.observe != nil || p.observePtr != nil {
			projector.IntoBound(f, role, ragel.RawView, row)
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
	if !projector.IntoBound(f, role, from.view, row) {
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
