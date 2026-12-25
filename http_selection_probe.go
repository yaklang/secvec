//go:build minirehs_regions

package secvec

import (
	"errors"

	"github.com/yaklang/minirehs/ragel"
)

// HTTPSelectionOrder selects a secondary preference for the probe only.
// Exact ties at the admission boundary use wire order by default. All
// retained values are emitted in the original rank and index order.
type HTTPSelectionOrder uint8

const (
	HTTPSelectionWire HTTPSelectionOrder = iota
	HTTPSelectionLength
	HTTPSelectionWindow
)

// HTTPSelectionProbe studies an alternate K or tie breaker on the same
// scan, before classification. Selection must have a finite MaxK in
// 1..256. Visit runs synchronously. Do not reenter the workspace.
type HTTPSelectionProbe struct {
	Selection ragel.RegionSelection
	Order     HTTPSelectionOrder
	Visit     func(HTTPSelectionSample)
}

// HTTPSelectionSample is a second readout for evaluation and training.
// It includes only values used by the pooled request model. Supplemental
// identifiers never enter that pool. Fields have no names or predictions
// and borrow storage until Visit returns. The vector contains a copy of
// the same global features followed by the alternate local pool.
//
// SelectionCapped and MaxDeselected describe value selection only. Use
// the actual detector result for coverage, classification and attribution.
type HTTPSelectionSample struct {
	Vector          HTTPMultiVector
	Fields          []HTTPRegion
	Deselected      int
	MaxDeselected   float32
	SelectionCapped bool
}

// SetSelectionProbe enables an independent observation for multi-vector
// requests, including HTTPDetector. It never feeds a detector or changes
// its budgets. It uses O(probe MaxK) extra storage. Nil disables the
// observation and releases its buffers. Direct SelectHTTPRegionsInto
// calls do not compute the global vector and do not invoke the probe.
func (w *HTTPRegionWorkspace) SetSelectionProbe(o *HTTPSelectionProbe) error {
	if w == nil {
		return errors.New("secvec: selection probe needs a workspace")
	}
	if o == nil {
		w.probe = nil
		return nil
	}
	if o.Order > HTTPSelectionWindow || o.Visit == nil || o.Selection.MaxK < 1 || o.Selection.MaxK > 256 {
		return errors.New("secvec: selection probe needs a valid order, callback and MaxK in 1..256")
	}
	p := &httpSelectionProbe{options: *o}
	if err := p.top.Reset(o.Selection); err != nil {
		return err
	}
	w.probe = p
	return nil
}

type httpSelectionProbe struct {
	options     HTTPSelectionProbe
	top         ragel.RegionTopK
	denseGlobal HTTPGlobalVector
	useDense    bool
	slots       []httpSelectionSlot
	fields      []HTTPRegion
}

type httpSelectionSlot struct {
	prefix [88]float32
	window ragel.SyntaxWindow
	meta   httpFieldMeta
	hasAlt bool
}

func (p *httpSelectionProbe) isSparse(sparseActive bool) bool {
	sel := p.options.Selection
	return sparseActive && sel.ExpandAt >= minHTTPValueRank && sel.MinK <= 2 && !(sel.MinK > 0 && sel.MinK == sel.MaxK)
}

func (p *httpSelectionProbe) begin(windows, sparseActive bool) error {
	if !windows && p.options.Order == HTTPSelectionWindow {
		return errors.New("secvec: window selection probe requires syntax windows")
	}
	p.slots, p.fields = p.slots[:0], p.fields[:0]
	p.useDense = sparseActive && !p.isSparse(sparseActive)
	if p.useDense {
		p.denseGlobal = HTTPGlobalVector{}
	}
	sel := p.options.Selection
	if p.isSparse(sparseActive) {
		sel.MinK = 0
	}
	return p.top.Reset(sel)
}

// Keep expansion and all primary scores intact. Within low score ties
// preserve risk-bearing or unresolved values first. The window policy
// prefers more distinct punctuation and whitespace categories, then
// length, saturating at the payload length coordinate's 4096-byte cap.
func (p *httpSelectionProbe) offer(i int, score, risk float32, n int, m *httpFieldMeta, v *PVec2x, window ragel.SyntaxWindow) {
	var priority uint32
	if p.options.Order != HTTPSelectionWire && score < minHTTPValueRank {
		if risk != 0 || m.broken || m.truncated || m.conflict || m.overflow {
			priority = ^uint32(0)
		} else {
			priority = uint32(min(n, 4096))
			if p.options.Order == HTTPSelectionWindow {
				for _, x := range [...]uint8{window.Spaces, window.Brackets, window.Quotes, window.Escapes, window.Operators, window.Separators} {
					if x != 0 {
						priority += 1 << 16
					}
				}
			}
		}
	}
	slot, ok := p.top.OfferWithPriority(i, score, priority)
	if !ok {
		return
	}
	if slot == len(p.slots) {
		p.slots = append(p.slots, httpSelectionSlot{})
	}
	s := &p.slots[slot]
	copy(s.prefix[:], v[:88])
	s.window = window
	if m != nil {
		s.meta = *m
		s.hasAlt = true
	} else {
		s.hasAlt = false
	}
}

func (p *httpSelectionProbe) finish(w *HTTPRegionWorkspace, route *httpTokenSketch, count float32) {
	b := &w.frame.batch
	for _, r := range p.top.Finish() {
		f, slot := &b.slots[r.Index], &p.slots[r.Slot]
		p.fields = append(p.fields, HTTPRegion{Index: r.Index, Location: f.loc, Rank: r.Score, Window: slot.window})
		savedMeta := w.views.fields[r.Index]
		if p.useDense && slot.hasAlt {
			w.views.fields[r.Index] = slot.meta
		}
		w.totals.finishPrefix(&w.views, r.Index, f, &slot.prefix, &w.budget.block, b, route, count, &p.fields[len(p.fields)-1].Vector)
		if p.useDense && slot.hasAlt {
			w.views.fields[r.Index] = savedMeta
		}
	}
	// Use the production pooling arithmetic on isolated storage. The
	// observer cannot mutate the prediction's fields or global vector.
	var report HTTPMultiReport
	if p.useDense {
		n := len(w.frame.batch.slots) - w.totals.identifiers
		savedSparse, savedZV := w.sparseActive, w.zeroSignalValues
		w.sparseActive, w.zeroSignalValues = false, 0
		p.denseGlobal.finish(w, n, count)
		w.sparseActive, w.zeroSignalValues = savedSparse, savedZV
		copy(report.Vector[:128], p.denseGlobal[:])
	} else {
		copy(report.Vector[:128], w.global[:])
	}
	report.Regions.Fields = p.fields
	report.pool()
	dropped, highest := p.top.Discarded()
	if p.isSparse(w.sparseActive) {
		dropped += w.zeroSignalValues
	}
	p.options.Visit(HTTPSelectionSample{
		Vector: report.Vector, Fields: p.fields[:len(p.fields):len(p.fields)], Deselected: dropped, MaxDeselected: highest,
		SelectionCapped: dropped > 0 && highest >= p.options.Selection.ExpandAt,
	})
}
