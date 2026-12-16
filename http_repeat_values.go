//go:build minirehs_regions

package secvec

import (
	"bytes"

	"github.com/yaklang/minirehs/ragel"
)

// The optional secvec_repeat_values build trades up to two standalone
// scratches per busy workspace for repeated Query, Form and JSON values.
// Indices, keys, projections and eligibility never cross request boundaries.
// A region visitor cannot lend a scratch to a future batch. Each occupied
// slot instead owns one scan, including its flags, offsets and decoder state.
type httpRepeatedValue struct {
	sc       *ragel.Scratch
	key      [64]byte
	n        int
	prefix   PVec2x
	spectrum pendingSpectrum
}

type httpRepeatCache struct {
	slots [2]httpRepeatedValue
	opts  ragel.StreamOptions
	err   error
}

// Only the first 24 fields can activate a slot. Two recent values suffice
// to recognize alternating enumerations. Pin each repeated value for the
// rest of this request, without eviction or hashing untrusted field data.
type httpRepeatPlan struct {
	recent, pinned [2]int
	next, used     int
}

func (p *httpRepeatPlan) admit(w *HTTPRegionWorkspace, i int, raw []byte, opts *ragel.StreamOptions) bool {
	if len(raw) < 8 || len(raw) > 64 || i >= 24 && p.used == 0 {
		return false
	}
	b := &w.frame.batch
	m, f := &w.views.fields[i], &b.slots[i]
	if !m.semanticValue() || m.quotedRecord || m.argument != 0 || m.filename ||
		len(raw) != len(f.value) || len(raw) > w.decodeLimit() ||
		f.loc != LocQuery && (f.loc != LocBody || m.container != httpJSON && m.container != httpForm) {
		return false
	}
	for j := 0; j < p.used; j++ {
		if bytes.Equal(b.rawSlices[p.pinned[j]], raw) {
			m.repeatSlot = uint8(j + 1)
			return true
		}
	}
	if p.used == len(p.pinned) || i >= 24 {
		return false
	}
	for _, previous := range p.recent {
		if previous == 0 || !bytes.Equal(b.rawSlices[previous-1], raw) {
			continue
		}
		// Standalone scans can infer a query plus. Exclude literal plus
		// and JSON-string mode, so all decoding decisions are identical.
		if bytes.IndexByte(raw, '+') >= 0 {
			return false
		}
		p.pinned[p.used] = i
		p.used++
		m.repeatSlot = uint8(p.used)
		if w.repeats == nil {
			w.repeats = new(httpRepeatCache)
		}
		w.repeats.opts = *opts
		return true
	}
	p.recent[p.next] = i + 1
	p.next ^= 1
	return false
}

func (c *httpRepeatCache) get(w *HTTPRegionWorkspace, i int, raw []byte) (*httpRepeatedValue, bool) {
	if c.err != nil {
		return nil, false
	}
	m := &w.views.fields[i]
	slot := &c.slots[m.repeatSlot-1]
	m.repeatSlot = 0
	if slot.n == len(raw) && bytes.Equal(slot.key[:slot.n], raw) {
		return slot, true
	}
	if slot.sc == nil {
		slot.sc, c.err = w.engine.prog.NewScratch()
		if c.err != nil {
			return nil, false
		}
	}
	// Never let a standalone action retain a slice of the caller's frame.
	slot.n = copy(slot.key[:], raw)
	_, c.err = w.engine.prog.ScanStream(slot.key[:slot.n:slot.n], 0, c.opts, slot.sc)
	if c.err != nil {
		return nil, false
	}
	return slot, false
}

func (w *HTTPRegionWorkspace) clearHTTPRepeats() {
	if c := w.repeats; c != nil {
		for i := range c.slots {
			slot := &c.slots[i]
			*slot = httpRepeatedValue{sc: slot.sc}
		}
		c.opts, c.err = ragel.StreamOptions{}, nil
	}
}
