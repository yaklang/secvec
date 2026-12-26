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

type context struct {
	wire, raw, norm []byte
	field           int
}

type query struct {
	op                     string
	field, view, off, size int
	selector               any
}

var (
	ctx    context
	seen   map[query]struct{}
	visits map[string]*Visits
	sites  map[string]*Visits
)

func BeginPasses() {
	Begin()
	seen = make(map[query]struct{})
	visits = make(map[string]*Visits)
	sites = make(map[string]*Visits)
}

func EndPasses() any {
	if ctx.wire != nil {
		panic("probe: leaked request")
	}
	result := struct {
		Visits, Sites map[string]*Visits
		Scan          any
	}{visits, sites, End()}
	seen, visits, sites = nil, nil, nil
	return result
}

type request struct{}

func Request(wire []byte) request {
	if active {
		if ctx.wire != nil {
			panic("probe: overlapping requests")
		}
		ctx = context{wire: wire, field: -1}
	}
	return request{}
}

func (request) Done() {
	if active {
		ctx = context{}
		clear(seen)
	}
}

func Field(i int, raw, norm []byte) context {
	if !active {
		return context{}
	}
	prev := ctx
	ctx = context{wire: prev.wire, raw: raw, norm: norm, field: i}
	return prev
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

func source(b []byte) (view, at int) {
	if i := offset(b, ctx.raw); i >= 0 {
		return 1, i
	}
	if i := offset(b, ctx.norm); i >= 0 {
		return 2, i
	}
	if i := offset(b, ctx.wire); i >= 0 {
		return 3, i
	}
	return 0, -1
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
	view, at := source(b)
	repeat := false
	if view != 0 {
		// Use the exact selector, never a digest or a folded surrogate.
		// Unknown scratch views cannot establish repetition.
		k := query{op, ctx.field, view, at, len(b), selector}
		_, repeat = seen[k]
		if !repeat {
			seen[k] = struct{}{}
		}
	}
	label := [...]string{".unresolved", ".raw", ".norm", ".wire"}[view]
	update(visits, op, len(b), extent, repeat, view == 0)
	update(visits, op+label, len(b), extent, repeat, view == 0)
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
	return i
}

func LastIndexByte(site string, b []byte, c byte) int {
	i := bytes.LastIndexByte(b, c)
	n := len(b)
	if i >= 0 {
		n -= i
	}
	visit("last_index_byte", site, b, c, n)
	return i
}
