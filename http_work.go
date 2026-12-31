package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

// HTTPWork is an opt-in, aggregate measurement for one worker.
// Totals are logical intervals. Calls and widths for unverified lookups
// are reported separately. No key, value, field span or request survives
// the end of a measurement. Its zero value is usable.
type HTTPWork struct {
	Counters     map[string]ragel.WorkCount
	Locations    map[ParamLocation]map[string]ragel.WorkCount
	Reads        ragel.WorkSummary
	MessageLimit int

	// Roles uses protocol role IDs, not labels or value hashes.
	Roles  map[ragel.Role]FieldWork
	ledger ragel.WorkLedger
	last   int
}

type FieldWork struct {
	Fields, Bytes, Complete, Empty, Metadata, Partial, Incomplete             uint64
	Source, Derived, Shared, Matcher, Islands, TransformFaults                uint64
	Ranked, Sparse, Identifiers, Committed, Missing                           uint64
	SyntaxColumns, SyntaxSymbols, SyntaxMapped, SyntaxInvalid, SyntaxOverflow uint64
	SyntaxPrimary, SyntaxAlternate, SyntaxInherited                           uint64
}

func (m *HTTPWork) begin(n int) {
	m.ledger.Limit = m.MessageLimit
	m.ledger.Begin()
	m.last = -1
	if m.Roles == nil {
		m.Roles = make(map[ragel.Role]FieldWork)
	}
	if m.Counters == nil {
		m.Counters = make(map[string]ragel.WorkCount)
	}
	if m.Locations == nil {
		m.Locations = make(map[ParamLocation]map[string]ragel.WorkCount)
	}
	m.add("message", "", n)
}
func (m *HTTPWork) close() {
	m.ledger.Close()
	m.Reads = m.ledger.Total
}
func (m *HTTPWork) Reset() {
	m.ledger.Reset()
	m.Reads = ragel.WorkSummary{}
	clear(m.Roles)
	clear(m.Counters)
	for _, v := range m.Locations {
		clear(v)
	}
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

func terminalReceipt(f *ragel.FieldFacts) bool {
	return f.Raw.HasTerminal && f.Raw.Terminal.Forms&vecplan.RankedTextForms != 0 && f.RawEnd-f.RawStart == f.Raw.Bytes
}

func workLocation(f *FieldResult) ParamLocation {
	switch f.Identity.Part {
	case plans.FlowQueryValue, plans.FlowQueryName:
		return LocQuery
	case plans.FlowCookieName, plans.FlowCookieValue, plans.FlowSetCookieName, plans.FlowSetCookieValue:
		return LocCookie
	case plans.FlowMethod, plans.FlowProtocol, plans.FlowTarget:
		return LocPath
	case plans.FlowHeaderName, plans.FlowHeaderValue, plans.FlowAttributeName, plans.FlowAttributeValue:
		return LocHeader
	}
	if f.Role == plans.TrailerName || f.Role == plans.TrailerValue {
		return LocHeader
	}
	return LocBody
}

func workValue(r *FieldResult) bool {
	switch r.Identity.Part {
	case plans.FlowFormValue, plans.FlowQueryValue, plans.FlowCookieValue, plans.FlowJSONString, plans.FlowJSONLiteral, plans.FlowBody, plans.FlowPartData:
		return true
	}
	return false
}

func directReceipt(r *FieldResult, ok bool) bool {
	if !ok || r.Identity.Discontinuous || r.Facts.Raw.Bytes == 0 {
		return false
	}
	switch r.Identity.Part {
	case plans.FlowQueryValue, plans.FlowFormValue, plans.FlowCookieValue:
		return terminalReceipt(&r.Facts)
	}
	return false
}

// receipt runs at physical field commitment, before filtering, budgeting
// and ranking. Never charge a committed surface merely for having a span:
// only transitions reported by the shared cursor are known visits.
func (m *HTTPWork) receipt(r *FieldResult, ok bool) {
	f, stats, id := &r.Facts, r.TextWork, r.Identity
	loc, n := workLocation(r), f.Raw.Bytes
	m.add("field", loc, n)
	a := m.Roles[r.Role]
	a.Fields++
	a.Bytes += uint64(n)
	switch r.State {
	case FieldEmpty:
		a.Empty++
	case FieldPartial:
		a.Partial++
	case FieldIncomplete:
		a.Incomplete++
	case FieldUnsubscribed:
		a.Metadata++
	default:
		if ok {
			a.Complete++
		} else {
			a.Missing++
		}
	}
	a.Source += uint64(stats.RawBytes)
	a.Derived += uint64(stats.DerivedBytes)
	a.Shared += uint64(stats.JoinedBytes)
	a.Matcher += uint64(stats.MatcherSteps)
	a.Islands += uint64(stats.IslandStarts)
	syntax := r.Signals.Syntax
	if d := syntax.Delivery; d.Committed {
		a.SyntaxColumns++
		a.SyntaxSymbols += uint64(d.Reduced)
		a.SyntaxPrimary += uint64(d.Work.Primary)
		a.SyntaxAlternate += uint64(d.Work.Alternate)
		a.SyntaxInherited += uint64(d.Work.Inherited)
		if d.View != ragel.RawView {
			a.SyntaxMapped++
		}
		if d.Status&ragel.Overflow != 0 || syntax.Status.HasOverflow() {
			a.SyntaxOverflow++
		}
		if d.Status&(ragel.Invalid|ragel.Partial) != 0 {
			a.SyntaxInvalid++
		}
	}
	if f.Derived.Transform != 0 {
		a.TransformFaults++
		m.add("derived-transform", loc, n)
	}
	m.Roles[r.Role] = a
	value := workValue(r)
	if value {
		m.add("framed-value", loc, n)
		m.add("value-span", loc, n)
	}
	switch {
	case directReceipt(r, ok):
		m.add("field-ticket", loc, n)
	case ok:
		m.add("field-received", loc, n)
	default:
		m.add("field-remaining", loc, n)
		if value && r.State != FieldEmpty {
			m.add("value-unresolved", loc, n)
		}
	}
	if id.Ordinal <= m.last {
		m.add("repeat-commit", loc, n)
	}
	m.last = id.Ordinal
	if stats.RawBytes != n || stats.JoinedBytes > stats.DerivedBytes {
		m.ledger.Unknown(n)
		return
	}
	v := ragel.WorkView{WorkOrigin: ragel.WorkOrigin{Field: id.Ordinal, Role: uint16(r.Role), Start: f.RawStart, End: f.RawEnd, Mapped: !id.Discontinuous && f.RawEnd-f.RawStart == n && id.Origin == ragel.PhysicalOrigin}, Policy: uint32(id.Origin)}
	m.ledger.Visit(v, ragel.WorkOperation{Kind: 1}, 0, stats.RawBytes)
	if stats.DerivedBytes > stats.JoinedBytes {
		v.Transform = uint32(f.Derived.View) + 1
		m.ledger.Visit(v, ragel.WorkOperation{Kind: 1}, stats.JoinedBytes, stats.DerivedBytes)
	}
}
func (m *HTTPWork) dispatch(r *FieldResult, loc ParamLocation, complete, identifier, sparse bool) {
	n := r.Facts.Raw.Bytes
	a := m.Roles[r.Role]
	a.Committed++
	path := "ranked"
	if identifier {
		a.Identifiers++
		path = "identifier"
	} else if sparse {
		a.Sparse++
		path = "sparse"
	} else {
		a.Ranked++
	}
	m.Roles[r.Role] = a
	m.add("commit-"+path, loc, n)
	if !complete && r.State != FieldEmpty {
		m.add("incomplete-ranked", loc, n)
	}
	if workValue(r) {
		m.add("value-"+path, loc, n)
	}
	if directReceipt(r, complete) {
		m.add("committed-ticket", loc, n)
		m.add("ticket-"+path, loc, n)
	}
}
func (m *HTTPWork) closure(c FieldCoverage, used int) {
	if c.Flow.Dropped != 0 {
		m.add("dropped-message", "", c.Flow.Dropped)
		m.ledger.Unknown(0)
	}
	if c.WireBytes != used {
		m.add("span-mismatch", "", used)
		m.ledger.Unknown(used)
	}
}
