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
	documentFault bool
	labelDisplay  string
	dissect       bool
	attachments   *httpParamViews
	layoutScreen  bool
	endpoint      *[]byte
	pendingName   PhysicalFieldKey
	fold          *payloadFold
	keep          *payloadCapture
	capture       *payloadCapture // passive HTTP capture, never enables an omitted action
	hasWide       bool
	hasActMeta    bool
	profile       SensitivityProfile
	observe       func(FieldResult)
	observePtr    func(*FieldResult)
	valueFacts    func(ragel.FlowOutput, bool)
	structure     func(ragel.FlowOutput)
	actions       func(FieldActionFacts)
	keys          *parameterKeys
	orderedSignal *lexicalSignal
	argument      argumentEvidence
	cookies       cookieEvidence
	dst           ProjectionSink
	coverage      ProjectionProgress
	res           FieldResult
}

func (p *fieldProjection) ObserveWholeActions() bool { return p.actions != nil }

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
	if f == nil || f.Status != 0 || id.Discontinuous {
		return false
	}
	if f.Raw.Bytes == 0 {
		return true
	}
	if exactProtocol(o, id.Part) != 0 {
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
	plan, _ := standaloneActions()
	keep := p.keep
	if keep == nil {
		keep = p.capture
	}
	return p.fold.bind(plan, p.profile, nil, keep, &p.res.Projection)
}
func (p *fieldProjection) CommitField(o ragel.FlowOutput) {
	res := &p.res
	f, fRole := o.FactsPtr()
	if f == nil {
		res.Facts = ragel.FieldFacts{Status: ragel.Invalid}
		f = &res.Facts
	} else if p.observe != nil || p.observePtr != nil {
		// Even internal deliveries use the same owned observation. The
		// projection-only sink has no need for this additional copy.
		res.Facts = *f
		f = &res.Facts
	}
	id := o.Identity()
	from := fieldOrigin{id: id, start: f.RawStart, end: f.RawEnd}
	c := &p.coverage
	c.fields++
	switch id.Part {
	case plans.FlowJSONLiteral:
		// The full scalar grammar validates the entire literal at EOF.
		p.documentFault = p.documentFault || f.Raw.Status&ragel.Invalid != 0
	case plans.FlowJSONName, plans.FlowJSONString:
		u := &f.Raw.Surface
		p.documentFault = p.documentFault || f.Derived.Transform != 0 || f.Raw.Mask[0]&0xffffffff != 0 || u.UTF8Checked && !u.ValidUTF8
	}
	c.status |= f.Status
	res.KeyForms, res.MemberForms = o.MemberForms()
	if o.CopyItem(&res.Item) {
		res.HasItem = true
	} else if res.HasItem {
		res.Item = ragel.ListEvent{}
		res.HasItem = false
	}
	if p.keys != nil {
		p.keys.observe(o)
	}
	res.physicalColumn = false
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
			original, physical := o.OriginalActions()
			var generation uint64
			if k := p.keep; k != nil {
				k.output.ready = state == FieldReady && res.Projection.Complete() && (k.output.terminal.admitted || k.output.segment.ids != nil)
				generation, k.active, k.field = k.generation, true, o
				k.output.sample, k.output.sampled = sample, haveSample
			}
			p.actions(FieldActionFacts{View: o.ActionView(), retained: p.keep, generation: generation, Source: source, HasSource: subscribed, Original: original, HasOriginal: physical, Identity: id, Role: o.SourceRole(), Start: f.RawStart, End: f.RawEnd, Actions: a, State: state, Missing: res.Projection.Missing})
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
		res.Exact, _ = o.Exact(ragel.RawView)
		res.Identity = id
		res.Signals = fieldSignals(o, id.Part)
		res.TextWork = o.TextWork()
		res.KeyStart, res.KeyEnd, _ = o.ScopedKey()
		p.bindCommittedName(o, res, f, id)
		res.Role = o.SourceRole()
		res.View = from.view
		res.State = state
		res.constant = constant
		res.Shared = o.Alias()
		p.takeLayout(o, res, f)
		res.SharedPrefix = o.SharedPrefix()
		if state != FieldReady && state != FieldPartial && state != FieldIncomplete {
			res.Projection = projector.Projection{}
		}
		if p.observePtr != nil {
			if p.valueFacts != nil {
				_, active := o.Actions()
				spelling := o.ActionSpelling()
				p.valueFacts(o, active && !spelling.Sampled && !spelling.Reduced && state == FieldReady && !id.Discontinuous && f.Raw.Status == 0)
			}
			if p.structure != nil {
				p.structure(o)
			}
			p.labelDisplay = o.ExtendedDisplay()
			p.observePtr(res)
			p.labelDisplay = ""
			if p.capture != nil {
				p.capture.output.ready = false
			}
		} else {
			p.observe(*res)
		}
	}
}

func (p *fieldProjection) project(o ragel.FlowOutput, f *ragel.FieldFacts, role ragel.Role, from *fieldOrigin, row *projector.Projection) (FieldState, int) {
	id, c := from.id, &p.coverage
	if id.Part == plans.FlowCookieValue || id.Part == plans.FlowCookieName && (id.Bare || id.Joined) {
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
		if o.RecoveredSource() || active && o.ActionView() == ragel.RawView {
			from.view = ragel.RawView
		}
	}
	const hardFieldGap = ragel.Pending | ragel.Partial | ragel.Overflow | ragel.Truncated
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
	if f.Status&hardFieldGap != 0 || (!active && !o.RecoveredSource() && f.Derived.Transform != 0) {
		// Expression capacity is independent of the raw action stream.
		// Leave the field unavailable to the detector even when every
		// coordinate was actually committed for the dissection API.
		if p.dissect && active && action.Status() == 0 && o.ActionView() == ragel.RawView &&
			p.fold != nil && p.fold.main == row && row.Complete() &&
			completeOccurrence(f, id, o.ActionSpelling()) {
			p.res.physicalColumn = true
			return FieldIncomplete, 0
		}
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
