package secvec

import (
	"bytes"
	"encoding/binary"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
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

const (
	fieldVecSmallSets   = 512
	fieldVecSmallMaxLen = 128
	fieldVecLargeSets   = 128
	fieldVecLargeMaxLen = 1024
)

type fieldVecSmallEntry struct {
	hash  uint64
	vec   PVec2x
	buf   [fieldVecSmallMaxLen]byte
	part  ragel.FlowPart
	role  ragel.Role
	view  ragel.GrammarView
	width uint16
	valid bool
}

type fieldVecLargeEntry struct {
	hash  uint64
	vec   PVec2x
	buf   [fieldVecLargeMaxLen]byte
	part  ragel.FlowPart
	role  ragel.Role
	view  ragel.GrammarView
	width uint16
	valid bool
}

type fieldVecSmallSet struct {
	ways [2]fieldVecSmallEntry
	mru  uint8
}

type fieldVecLargeSet struct {
	ways [2]fieldVecLargeEntry
	mru  uint8
}

type fieldVecCache struct {
	small [fieldVecSmallSets]fieldVecSmallSet
	large [fieldVecLargeSets]fieldVecLargeSet
}

func (c *fieldVecCache) lookup(part ragel.FlowPart, role ragel.Role, view ragel.GrammarView, raw []byte) (PVec2x, bool) {
	n := len(raw)
	if n == 0 || n > fieldVecLargeMaxLen {
		return PVec2x{}, false
	}
	h := hashFieldBuffer(part, role, view, raw)
	if n <= fieldVecSmallMaxLen {
		set := &c.small[h&(fieldVecSmallSets-1)]
		for w := range set.ways {
			e := &set.ways[w]
			if e.valid && e.hash == h && e.part == part && e.role == role && e.view == view && int(e.width) == n && bytes.Equal(e.buf[:n], raw) {
				set.mru = uint8(w)
				return e.vec, true
			}
		}
		return PVec2x{}, false
	}
	set := &c.large[h&(fieldVecLargeSets-1)]
	for w := range set.ways {
		e := &set.ways[w]
		if e.valid && e.hash == h && e.part == part && e.role == role && e.view == view && int(e.width) == n && bytes.Equal(e.buf[:n], raw) {
			set.mru = uint8(w)
			return e.vec, true
		}
	}
	return PVec2x{}, false
}

func (c *fieldVecCache) store(part ragel.FlowPart, role ragel.Role, view ragel.GrammarView, raw []byte, vec PVec2x) {
	n := len(raw)
	if n == 0 || n > fieldVecLargeMaxLen {
		return
	}
	h := hashFieldBuffer(part, role, view, raw)
	if n <= fieldVecSmallMaxLen {
		set := &c.small[h&(fieldVecSmallSets-1)]
		slot := 1 - int(set.mru)
		if !set.ways[0].valid {
			slot = 0
		} else if !set.ways[1].valid {
			slot = 1
		}
		e := &set.ways[slot]
		e.hash, e.vec, e.part, e.role, e.view, e.width, e.valid = h, vec, part, role, view, uint16(n), true
		copy(e.buf[:], raw)
		set.mru = uint8(slot)
		return
	}
	set := &c.large[h&(fieldVecLargeSets-1)]
	slot := 1 - int(set.mru)
	if !set.ways[0].valid {
		slot = 0
	} else if !set.ways[1].valid {
		slot = 1
	}
	e := &set.ways[slot]
	e.hash, e.vec, e.part, e.role, e.view, e.width, e.valid = h, vec, part, role, view, uint16(n), true
	copy(e.buf[:], raw)
	set.mru = uint8(slot)
}

func hashFieldBuffer(part ragel.FlowPart, role ragel.Role, view ragel.GrammarView, b []byte) uint64 {
	const prime = 0x9e3779b185ebca87
	h := ((uint64(part)*0x517cc1b727220a95 ^ uint64(role)*0x94d049bb133111eb ^ uint64(view)*0xbf58476d1ce4e5b9) ^ uint64(len(b))) * prime
	for len(b) >= 8 {
		h = (h ^ binary.LittleEndian.Uint64(b)) * prime
		h ^= h >> 33
		b = b[8:]
	}
	for _, c := range b {
		h = (h ^ uint64(c)) * prime
	}
	return h ^ h>>32
}

type fieldProjection struct {
	fold          *payloadFold
	keep          *payloadCapture
	vecCache      *fieldVecCache
	cachedVec     PVec2x
	cachedHit     bool
	cleanFraming  bool
	hasWide       bool
	hasActMeta    bool
	profile       SensitivityProfile
	observe       func(FieldResult)
	observePtr    func(*FieldResult)
	actions       func(FieldActionFacts)
	orderedSignal *lexicalSignal
	argument      argumentEvidence
	cookies       cookieEvidence
	dst           ProjectionSink
	coverage      ProjectionProgress
	res           FieldResult
}

func (p *fieldProjection) ObserveWholeActions() bool { return p.actions != nil }

// SkipFieldActions implements ragel.ActionGate. Using only the already-committed
// Rollup, Forms, Word, Exact, Property and Surface facts from the same single
// FlowCursor pass, it skips heavy FlowActionPlan execution whenever the field
// already has an exact 128d vector (empty, protocol constant, or certified clean
// scalar) or is a clean framing-only HTTP header.
func (p *fieldProjection) SkipFieldActions(o ragel.FlowOutput) bool {
	p.cachedHit = false
	p.cleanFraming = false
	if p.actions != nil || p.orderedSignal != nil {
		return false
	}
	id := o.Identity()
	if id.Part == ragel.FlowContent {
		return false
	}
	f, fRole := o.FactsPtr()
	if f == nil || f.Raw.Bytes == 0 {
		return true
	}
	// 1. Exact protocol constant hit (HeaderValue / CookieValue).
	if f.Status == 0 && (id.Part == plans.FlowCookieValue || id.Part == plans.FlowHeaderValue) {
		if tok, ok := o.Exact(ragel.RawView); ok && tok != 0 {
			if _, found := protocolEntry(int(tok)); found {
				return true
			}
		}
	}
	// 2. Clean framing-only HTTP header with zero syntax/attack triggers.
	if id.Part == plans.FlowHeaderValue && id.Property.ValueMask == 0 && f.Status == 0 &&
		isFramingOnlyHeaderRole(id.Property.Role) && isCleanHeaderFacts(&f.Raw) {
		p.cleanFraming = true
		return true
	}
	// 3. Clean scalar already certified to a complete 128d vector by projector.Classify.
	// Checked before vecCache because classified scalars never populate vecCache.
	v := &f.Raw
	if !o.Alias() && f.Derived.View != ragel.RawView {
		v = &f.Derived
	}
	if f.Status == 0 && v.Status == 0 && v.HasTerminal && v.Terminal.Rollup.Complete && v.Terminal.Rollup.Width == v.Bytes {
		word := v.Terminal.Word
		if word.Hits != 0 && word.Whole && v.Terminal.Forms&fieldplan.TextWord != 0 && v.Words == 0 && v.Classes == 0 && v.Islands == 0 {
			word.Hits = fieldplan.RelevantHits(word.Hits, v.Bytes)
		}
		if _, ok := projector.Classify(*v, v.Terminal.Forms, word); ok {
			return true
		}
	}
	// 4. Exact-spelling 2-tier 2-way LRU vector memo cache (100% bit-identical 128d reuse).
	if f.Status == 0 && p.vecCache != nil {
		av := o.ActionView()
		sv := &f.Raw
		if av != ragel.RawView {
			sv = &f.Derived
		}
		if raw := o.ActionBuffer(); len(raw) > 0 && len(raw) <= fieldVecLargeMaxLen && len(raw) == sv.Bytes {
			if vec, hit := p.vecCache.lookup(id.Part, fRole, av, raw); hit {
				p.cachedVec = vec
				p.cachedHit = true
				return true
			}
		}
	}
	// 5. Zero-syntax clean ASCII / JSON / binary / cookie proof whose attack primitives are zero.
	if f.Status == 0 && v.Status == 0 {
		if raw := o.ActionBuffer(); len(raw) > 0 && (len(raw) == v.Bytes || (id.Part == plans.FlowBody || id.Part == plans.FlowOpaque) && o.ActionSpelling().Sampled) {
			if isZeroSyntaxCleanASCII(id.Part, id.Property.Role, v, raw) {
				p.cleanFraming = true
				return true
			}
		}
	}
	return false
}

func isFramingOnlyHeaderRole(role ragel.Role) bool {
	switch role {
	case plans.HeaderContentLength, plans.HeaderTransferEncoding, plans.HeaderContentEncoding,
		plans.HeaderContentType, plans.HeaderConnection, plans.HeaderAccept,
		plans.HeaderAcceptLanguage, plans.HeaderFetchMode, plans.HeaderBrowser,
		plans.HeaderParameter, plans.HeaderTE, plans.HeaderUpgrade,
		plans.HeaderWebSocketKey, plans.HeaderWebSocketVersion, plans.HeaderHTTP2Settings:
		return true
	default:
		return false
	}
}

func isCleanHeaderFacts(v *ragel.ViewFacts) bool {
	if !v.Surface.Committed || v.Surface.Quotes != 0 || v.Surface.Depth != 0 || v.Surface.Imbalance != 0 || v.Islands != 0 || v.Words != 0 || v.Classes != 0 {
		return false
	}
	return !v.ContainsByte('<') && !v.ContainsByte('\'') && !v.ContainsByte('"') &&
		!v.ContainsByte('$') && !v.ContainsByte('`') && !v.ContainsByte('(') &&
		!v.ContainsByte('|') && !v.ContainsByte('%') && !v.ContainsByte('\\') && !v.ContainsByte(';')
}

func (p *fieldProjection) ColumnFold() ragel.ActionFold {
	if p.fold == nil {
		p.fold = new(payloadFold)
	}
	plan, _ := standaloneActions()
	return p.fold.bind(plan, p.profile, nil, p.keep)
}
func (p *fieldProjection) CommitField(o ragel.FlowOutput) {
	res := &p.res
	var f *ragel.FieldFacts
	var fRole ragel.Role
	var origRole ragel.Role
	var restoreRole bool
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
		} else {
			origRole = f.Role
			f.Role = fRole
			restoreRole = true
		}
		res.factsRef = f
	}
	id := o.Identity()
	from := fieldOrigin{id: id, start: f.RawStart, end: f.RawEnd}
	c := &p.coverage
	c.fields++
	c.status |= f.Status
	item, hasItem := o.Item()
	state, constant := p.project(o, f, &from, item, hasItem, &res.Projection)
	if restoreRole {
		f.Role = origRole
	}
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
		res.Exact, _ = o.Exact(ragel.RawView)
		res.Identity = id
		res.Role = o.SourceRole()
		res.View = from.view
		res.State = state
		res.constant = constant
		res.Item = item
		res.HasItem = hasItem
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
	if p.cachedHit {
		p.cachedHit = false
		if !o.Alias() && f.Derived.View != ragel.RawView {
			from.view = f.Derived.View
		}
		c.views++
		if o.Alias() {
			c.shared++
		}
		row.Vector = p.cachedVec
		row.RawStart = f.RawStart
		row.RawEnd = f.RawEnd
		row.Role = f.Role
		row.View = from.view
		row.MarkCleanComplete()
		return FieldReady, 0
	}
	if p.cleanFraming {
		p.cleanFraming = false
		if !o.Alias() && f.Derived.View != ragel.RawView {
			from.view = f.Derived.View
		}
		c.views++
		if o.Alias() {
			c.shared++
		}
		projector.Into(f, from.view, row)
		row.MarkCleanComplete()
		return FieldReady, 0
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
	const hardFieldGap = ragel.Pending | ragel.Partial | ragel.Overflow | ragel.Truncated
	if f.Raw.Bytes > 0 && (id.Part == ragel.FlowContent || active && f.Status&hardFieldGap == 0) {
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
				if p.vecCache != nil && f.Status == 0 && id.Part != ragel.FlowContent {
					av := o.ActionView()
					sv := &f.Raw
					if av != ragel.RawView {
						sv = &f.Derived
					}
					if raw := o.ActionBuffer(); len(raw) > 0 && len(raw) <= fieldVecLargeMaxLen && len(raw) == sv.Bytes {
						p.vecCache.store(id.Part, f.Role, av, raw, PVec2x(row.Vector))
					}
				}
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
		v := &f.Raw
		if from.view != ragel.RawView {
			v = &f.Derived
		}
		if v.HasTerminal && v.Terminal.Rollup.Complete && v.Terminal.Rollup.Width == v.Bytes {
			if raw := o.ActionBuffer(); len(raw) == v.Bytes && isZeroSyntaxCleanASCII(id.Part, id.Property.Role, v, raw) {
				row.MarkCleanComplete()
				return FieldReady, 0
			}
		}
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
