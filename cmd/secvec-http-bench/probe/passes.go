//go:build secvec_observe

package probe

import (
	"bytes"
	"unsafe"
)

// Visits counts logical calls and submitted spans. SearchedBytes is set
// only for operations with a known search extent, not speculative loads.
// No identifiers, keys, values or addresses are included in the report.
type Visits struct {
	Calls, SubmittedBytes, SearchedBytes          int64
	Repeats, RepeatedBytes, RepeatedSearchedBytes int64
	Unidentified                                  int64
}

// A view ID identifies a transform of one entire field. Offsets used as
// keys are relative to that view. Only the physical field is anchored to
// the wire. A position in a normalized buffer is not a wire offset.
type viewID uint8

const (
	unresolved viewID = iota
	rawView
	normView
	wireView
	base64View
	Percent
	Form
	JSON
)

var viewSuffix = [...]string{".unresolved", ".raw", ".norm", ".wire", ".b64", ".percent", ".form", ".json"}

type derivation struct {
	kind   viewID
	policy any
	base   []byte
}

type context struct {
	role, phase                string
	wire, raw, norm, b64       []byte
	field, wireStart, detached int
	live                       bool
	derived                    []derivation
}

type query struct {
	origin
	op        string
	off, size int
	selector  any
}

var (
	ctx    context
	seen   map[query]struct{}
	visits map[string]*Visits
	sites  map[string]*Visits
	roles  map[string]*Visits
)

func BeginPasses() {
	Begin()
	walks = newLedger()
	seen = make(map[query]struct{})
	visits = make(map[string]*Visits)
	sites = make(map[string]*Visits)
	roles = make(map[string]*Visits)
}

func EndPasses() any {
	if ctx.live {
		panic("probe: leaked request")
	}
	result := struct {
		Overlap              OverlapReport
		Visits, Sites, Roles map[string]*Visits
		Scan                 any
	}{walks.OverlapReport, visits, sites, roles, End()}
	walks = nil
	seen, visits, sites, roles = nil, nil, nil, nil
	return result
}

type request struct{}

func Request(wire []byte) request {
	if active {
		if ctx.live {
			panic("probe: overlapping requests")
		}
		ctx = context{wire: wire, field: -1, live: true}
	}
	return request{}
}

func (request) Done() {
	if active {
		if !ctx.live || ctx.field >= 0 {
			panic("probe: unbalanced request")
		}
		walks.finish(len(ctx.wire))
		ctx = context{}
		clear(seen)
	}
}

func Field(i int, raw, norm []byte) context { return Tracks(i, raw, norm, nil) }

func Tracks(i int, raw, norm, b64 []byte) context {
	if !active {
		return context{}
	}
	prev := ctx
	ctx = context{live: prev.live, wire: prev.wire, raw: raw, norm: norm, b64: b64, field: i, wireStart: offset(raw, prev.wire)}
	if ctx.wireStart < 0 {
		// A recycled slot and length do not prove the same detached source.
		walks.sequence++
		ctx.detached = walks.sequence
	}
	return prev
}

// Role is part of the field identity. Phase describes the consumer, so
// identical work across stages on the same source is still repeated.
func Role(role, phase string) {
	if active {
		ctx.role, ctx.phase = role, phase
	}
}

type Phase string

func Enter(phase string) Phase {
	prev := Phase(ctx.phase)
	if active {
		ctx.phase = phase
	}
	return prev
}
func (p Phase) Leave() {
	if active {
		ctx.phase = string(p)
	}
}

func (c context) Leave() {
	if active {
		ctx = c
	}
}

// Compare borrowed ranges only within the same request. There is no
// pointer-to-slice conversion and no address survives a call to offset.
func offset(b, base []byte) int {
	if len(b) == 0 || len(b) > len(base) {
		return -1
	}
	d := uintptr(unsafe.Pointer(unsafe.SliceData(b))) - uintptr(unsafe.Pointer(unsafe.SliceData(base)))
	if d <= uintptr(len(base)-len(b)) {
		return int(d)
	}
	return -1
}

// Bind a complete, field-owned spelling for the current callback. Never
// register temporary scratch, truncated prefixes, or independent subfields.
// A borrowed normalized track retains its original physical identity.
func Bind(kind viewID, policy any, src, out []byte) {
	if !active || len(src) == 0 || len(out) == 0 || len(src) != len(ctx.raw) || offset(src, ctx.raw) != 0 {
		return
	}
	if kind < Percent || kind > JSON {
		panic("probe: unsupported transform")
	}
	if offset(out, ctx.raw) >= 0 || offset(out, ctx.norm) >= 0 || offset(out, ctx.b64) >= 0 {
		return
	}
	item := derivation{kind, policy, out}
	for i := range ctx.derived {
		prev := ctx.derived[i].base
		if offset(prev, out) >= 0 || offset(out, prev) >= 0 {
			ctx.derived[i] = item
			return
		}
	}
	ctx.derived = append(ctx.derived, item)
}

func source(b []byte) (viewID, int, any) {
	if i := offset(b, ctx.raw); i >= 0 {
		return rawView, i, nil
	}
	if i := offset(b, ctx.norm); i >= 0 {
		return normView, i, nil
	}
	if i := offset(b, ctx.b64); i >= 0 {
		return base64View, i, nil
	}
	for _, v := range ctx.derived {
		if i := offset(b, v.base); i >= 0 {
			return v.kind, i, v.policy
		}
	}
	if i := offset(b, ctx.wire); i >= 0 {
		return wireView, i, nil
	}
	return unresolved, -1, nil
}

func update(table map[string]*Visits, name string, n, extent int, repeat, unknown bool) {
	row := table[name]
	if row == nil {
		row = &Visits{}
		table[name] = row
	}
	row.Calls++
	row.SubmittedBytes += int64(n)
	row.SearchedBytes += int64(extent)
	if repeat {
		row.Repeats++
		row.RepeatedBytes += int64(n)
		row.RepeatedSearchedBytes += int64(extent)
	}
	if unknown {
		row.Unidentified++
	}
}

func visit(op, site string, b []byte, selector any, extent int) {
	if !active || len(b) == 0 {
		return
	}
	view, at, policy := source(b)
	repeat := false
	if view != 0 {
		// Use the exact selector, never a digest or a folded surrogate.
		// Unknown scratch views cannot establish repetition.
		k := query{identity(view, policy), op, at, len(b), selector}
		_, repeat = seen[k]
		if !repeat {
			seen[k] = struct{}{}
		}
	}
	label := viewSuffix[view]
	update(visits, op, len(b), extent, repeat, view == 0)
	update(visits, op+label, len(b), extent, repeat, view == 0)
	if ctx.role != "" {
		update(roles, ctx.role+"/"+ctx.phase+"/"+op+label, len(b), extent, repeat, view == 0)
	}
	if site != "" {
		update(sites, site, len(b), extent, repeat, view == 0)
	}
}

// Visit groups only executions of the same operation on the same view.
// Pass a plan pointer or an exact scalar as selector, never a slice.
func Visit(op string, b []byte, selector any) {
	visit(op, "", b, selector, 0)
}

func IndexByte(site string, b []byte, c byte) int {
	i := bytes.IndexByte(b, c)
	n := len(b)
	if i >= 0 {
		n = i + 1
	}
	visit("index_byte", site, b, c, n)
	Prefix("index_byte", b, n)
	return i
}

func LastIndexByte(site string, b []byte, c byte) int {
	i := bytes.LastIndexByte(b, c)
	n := len(b)
	if i >= 0 {
		n -= i
	}
	visit("last_index_byte", site, b, c, n)
	Suffix("last_index_byte", b, n)
	return i
}
