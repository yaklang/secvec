package secvec

import "github.com/yaklang/minirehs/ragel"

// HTTPWork is an opt-in, aggregate measurement for one worker.
// Totals are logical intervals. Calls and widths for unverified lookups
// are reported separately. No key, value, field span or request survives
// the end of a measurement. Its zero value is usable.
type HTTPWork struct {
	Counters     map[string]ragel.WorkCount
	Locations    map[ParamLocation]map[string]ragel.WorkCount
	Reads        ragel.WorkSummary
	MessageLimit int

	ledger ragel.WorkLedger
	fields []workField
	spans  []framedWork
}

type framedWork struct {
	index, start, width int
	loc                 ParamLocation
}
type workField struct {
	path              string
	framed, committed bool
	view              ragel.WorkView
	loc               ParamLocation
}

func (m *HTTPWork) begin(n int) {
	m.ledger.Limit = m.MessageLimit
	m.ledger.Begin()
	if m.Counters == nil {
		m.Counters = make(map[string]ragel.WorkCount)
	}
	if m.Locations == nil {
		m.Locations = make(map[ParamLocation]map[string]ragel.WorkCount)
	}
	m.add("message", "", n)
}

func (m *HTTPWork) close() {
	// Only observations of an actual consumer classify the field. A
	// skipped, reused or interrupted slot is retained in the denominator.
	for _, f := range m.fields {
		label := f.path
		if label == "" {
			label = "field-remaining"
		}
		m.add(label, f.loc, f.view.End-f.view.Start)
		if f.framed && !f.committed {
			m.add("value-unresolved", f.loc, f.view.End-f.view.Start)
		}
	}
	m.ledger.Close()
	m.Reads = m.ledger.Total
	clear(m.fields)
	m.fields = m.fields[:0]
	clear(m.spans)
	m.spans = m.spans[:0]
}

// Reset discards totals between experiments. Call between messages.
func (m *HTTPWork) Reset() {
	m.ledger.Reset()
	m.Reads = ragel.WorkSummary{}
	clear(m.Counters)
	for _, v := range m.Locations {
		clear(v)
	}
	clear(m.fields)
	m.fields = m.fields[:0]
	clear(m.spans)
	m.spans = m.spans[:0]
}
func workIncrement(dst map[string]ragel.WorkCount, op string, n int) {
	c := dst[op]
	c.Add(n)
	dst[op] = c
}
func (m *HTTPWork) add(op string, loc ParamLocation, n int) {
	workIncrement(m.Counters, op, n)
	if loc != "" {
		bucket := m.Locations[loc]
		if bucket == nil {
			bucket = make(map[string]ragel.WorkCount)
			m.Locations[loc] = bucket
		}
		workIncrement(bucket, op, n)
	}
}

func workRole(loc ParamLocation) uint16 {
	switch loc {
	case LocPath:
		return 1
	case LocQuery:
		return 2
	case LocBody:
		return 3
	case LocHeader:
		return 4
	case LocCookie:
		return 5
	}
	return 0
}

// Bind after the framer has finished filtering and inserting identifiers.
// Matching is by occurrence in the same message, never by content.
func (m *HTTPWork) fieldsOf(b *httpParamBatch, raw []byte) {
	for i, x := range b.slots {
		buf := b.rawSlices[i]
		start, mapped := requestOffset(raw, buf)
		n := len(buf)
		origin := ragel.WorkOrigin{Field: i, Role: workRole(x.loc), Mapped: mapped, Start: start, End: start + n}
		m.fields = append(m.fields, workField{view: ragel.WorkView{WorkOrigin: origin}, loc: x.loc})
		m.add("field", x.loc, n)
		if !mapped {
			m.add("unmapped-field", x.loc, n)
		}
		if b.views != nil && i < len(b.views.fields) {
			fm := &b.views.fields[i]
			if fm.identifier {
				m.add("identifier", x.loc, n)
			}
			if fm.truncated || fm.broken || fm.overflow || fm.invalidEscapes != 0 {
				m.add("interrupted", x.loc, n)
			}
			if fm.projectionID != 0 {
				m.add("bound-projection", x.loc, n)
			}
		}
	}
	for _, span := range m.spans {
		f, ok := m.index(span.index)
		if !ok || f.loc != span.loc || f.view.End-f.view.Start != span.width || f.view.Mapped && f.view.Start != span.start {
			m.add("span-mismatch", span.loc, span.width)
			switch {
			case !ok:
				m.add("span-no-slot", span.loc, span.width)
			case f.loc != span.loc:
				m.add("span-role-change", span.loc, span.width)
			case f.view.End-f.view.Start != span.width:
				m.add("span-width-change", span.loc, span.width)
			case f.view.Start > span.start:
				m.add("span-shift-right", span.loc, span.width)
			default:
				m.add("span-shift-left", span.loc, span.width)
			}
			m.ledger.Unknown(span.width)
			continue
		}
		m.fields[span.index].framed = true
		m.ledger.Visit(f.view, ragel.WorkOperation{Kind: 256}, 0, span.width)
	}
	if b.stats.OmittedFields > 0 {
		m.add("omitted-message", "", len(raw))
	}
}

// The raw grammar is physically fused into pair framing. A transfer to
// a subscriber is counted here only once. The scanner may then visit the
// same physical interval under a separate operation.
func (m *HTTPWork) framed(i int, b *httpParamBatch, f *ragel.FieldFacts) {
	if i < 0 || i >= len(b.slots) || len(b.slots) != i+1 || len(b.rawSlices) != i+1 || f == nil {
		return
	}
	loc, n := b.slots[i].loc, f.Raw.Bytes
	m.add("framed-value", loc, n)
	if f.Derived.Transform != 0 {
		m.add("derived-transform", loc, n)
	}
	if f.Status != 0 {
		m.add("grammar-status", loc, n)
	}
	if !f.Raw.HasTerminal {
		m.add("no-terminal", loc, n)
	}
	if n > 64 {
		m.add("wide", loc, n)
	}
	if n == 0 {
		m.add("empty", loc, n)
	}
	if f.Raw.HasTerminal && (f.Raw.Terminal.Forms != 0) {
		m.add("form", loc, n)
	}
}

// A late protocol slot can precede already-framed values. Preserve
// occurrence identity across that insertion, including equal-width peers.
func (m *HTTPWork) insert(i int) {
	for j := len(m.spans) - 1; j >= 0 && m.spans[j].index >= i; j-- {
		m.spans[j].index++
	}
}

func (m *HTTPWork) index(i int) (workField, bool) {
	if uint(i) >= uint(len(m.fields)) {
		return workField{}, false
	}
	return m.fields[i], true
}

func (m *HTTPWork) path(i int, name string) {
	if f, ok := m.index(i); ok {
		if f.path != "" {
			m.add("repeat-delivery", f.loc, f.view.End-f.view.Start)
			return
		}
		m.fields[i].path = name
	}
}

// destination runs at the final commit, after any sharing or peer
// promotion. A bound projection alone says nothing about its destination.
// value-* measures physical, verified value fields. ticket-* measures
// those delivered by the direct protocol projection, once per occurrence.
func (m *HTTPWork) destination(i int, ranked bool) {
	f, ok := m.index(i)
	if !ok {
		return
	}
	n := f.view.End - f.view.Start
	if f.committed {
		m.add("repeat-commit", f.loc, n)
		return
	}
	m.fields[i].committed = true
	if ranked {
		m.add("commit-ranked", f.loc, n)
		if f.framed {
			m.add("value-ranked", f.loc, n)
		}
		if f.path == "field-ticket" {
			m.add("ticket-ranked", f.loc, n)
		}
	} else {
		m.add("commit-sparse", f.loc, n)
		if f.framed {
			m.add("value-sparse", f.loc, n)
		}
		if f.path == "field-ticket" {
			m.add("ticket-sparse", f.loc, n)
		}
	}
}

func (m *HTTPWork) event(e ragel.WorkEvent) {
	f, ok := m.index(e.Index)
	n := e.Hi - e.Lo
	if !ok {
		m.add("unbound-event", "", n)
		m.ledger.Unknown(n)
		return
	}
	view := f.view
	view.Transform = uint32(e.View)
	view.Policy = e.Policy
	op := ragel.WorkOperation{Kind: uint16(e.Kind), Budget: e.Budget}
	var name string
	switch e.Kind {
	case ragel.WorkCursor:
		name = "cursor"
		m.ledger.Visit(view, op, e.Lo, e.Hi)
	case ragel.WorkNativeStart:
		name = "native-initial"
	case ragel.WorkNativeResume:
		name = "native-resume"
	case ragel.WorkNativeEmpty:
		name = "native-zero-progress"
	case ragel.WorkLazyMorpheme:
		name = "morpheme"
		m.ledger.Visit(view, op, e.Lo, e.Hi)
	case ragel.WorkDerived:
		name = "derived-commit"
	case ragel.WorkFieldReduction:
		name = "island-capture"
	case ragel.WorkRegionSymbols:
		name = "island-subscription"
	case ragel.WorkRegionReuse:
		name = "island-reuse"
	case ragel.WorkRegionMissing:
		name = "island-missing"
	case ragel.WorkSketchAvailable:
		name = "sketch-raw-ready"
		if e.View == ragel.ViewDecoded {
			name = "sketch-decoded-ready"
		}
	case ragel.WorkWindowPublished:
		name = "window-summary"
	case ragel.WorkCommitted:
		name = "delivered"
	case ragel.WorkResolved:
		name = "view-lookup"
		m.ledger.Unknown(n)
	case ragel.WorkRejected:
		name = "view-missing"
	case ragel.WorkRescan:
		name = "rescan-handle"
	case ragel.WorkViewBuilt:
		name = "view-decode"
		m.ledger.Unknown(n)
	case ragel.WorkViewShared:
		name = "view-reused"
	case ragel.WorkAlias:
		name = "lane-alias"
	case ragel.WorkFocus:
		name = "focus-request"
		m.ledger.Unknown(n)
	case ragel.WorkLegacyCallback:
		name = "legacy-visitor"
		m.ledger.Unknown(n)
	default:
		name = "unclassified"
		m.ledger.Unknown(n)
	}
	m.add(name, f.loc, n)
}
