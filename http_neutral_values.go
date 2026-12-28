//go:build minirehs_regions

package secvec

import (
	"bytes"
	"encoding/binary"
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
)

// Two candidates per bucket. Byte comparisons use the current frame,
// so no raw value, digest or field name needs to survive the request.
const (
	valueSets     = 256
	valuePageSize = 32
)

// A row holds a one-based field index in this frame. A queued lane
// pins the row until consume, even if a colliding field arrives first.
type valueRow struct {
	index    int
	position uint16 // one-based, held across evictions within a request
	ready    bool
	refs     uint8
}

type valueProbe struct {
	index, slot int
}

type valuePrefix struct {
	prefix [88]float32
	window ragel.SyntaxWindow
}

type valueMemo struct {
	entries     [2 * valueSets]valueRow
	next        [valueSets]byte
	pending     [httpScanLanes]valueProbe
	read, write int
	count       uint16
	pages       [2 * valueSets / valuePageSize]*[valuePageSize]valuePrefix
}

// Keep capacity for the worker, but clear every populated prefix and
// all request-derived metadata, including entries evicted by collisions.
func (c *valueMemo) reset() {
	for i := 0; i < int(c.count); i += valuePageSize {
		clear(c.pages[i/valuePageSize][:min(valuePageSize, int(c.count)-i)])
	}
	clear(c.entries[:])
	clear(c.next[:])
	clear(c.pending[:])
	c.read, c.write, c.count = 0, 0, 0
}

// Reserve storage only after establishing that the value is neutral.
// A small repeated vocabulary consumes a single page even when its
// keys are distributed across the whole table.
func (c *valueMemo) save(slot int) *valuePrefix {
	e := &c.entries[slot]
	if e.position == 0 {
		c.count++
		e.position = c.count
		page := (c.count - 1) / valuePageSize
		if c.pages[page] == nil {
			c.pages[page] = new([valuePageSize]valuePrefix)
		}
	}
	e.ready = true
	return c.prefix(slot)
}

func (c *valueMemo) prefix(slot int) *valuePrefix {
	i := c.entries[slot].position - 1
	return &c.pages[i/valuePageSize][i%valuePageSize]
}

// This hash only chooses two candidates. Always check the entire value
// and its decoding mode, including when both ends are identical.
func valueBucket(raw []byte) int {
	h := binary.LittleEndian.Uint64(raw) ^ bits.RotateLeft64(binary.LittleEndian.Uint64(raw[len(raw)-8:]), 23)
	return int(((h ^ uint64(len(raw))) * 0x9e3779b97f4a7c15) >> 56)
}

func (c *valueMemo) lookup(w *HTTPRegionWorkspace, i int, raw []byte) (reserve, hit bool) {
	if len(raw) < 8 || len(raw) > 64 || len(raw) > w.decodeLimit() || c.write == len(c.pending) {
		return
	}
	f, m := &w.frame.batch.slots[i], &w.views.fields[i]
	if f.loc != LocQuery && f.loc != LocCookie && (f.loc != LocBody || m.container != httpForm && m.container != httpJSON) {
		return
	}
	if m.terminalCommand || ((f.loc == LocQuery || f.loc == LocBody) && len(f.name) >= 14 && m.nameBinding&bindingBean != 0) || len(f.value) != len(raw) || m.identifier || m.filename || m.quotedRecord || m.argument != 0 || m.component != httpValueOnly ||
		m.truncated || m.conflict || m.broken || m.overflow || m.noTrack || m.literal {
		return
	}
	set := valueBucket(raw)
	i0 := 2 * set
	for slot := i0; slot < i0+2; slot++ {
		e := &c.entries[slot]
		j := e.index - 1
		if j < 0 || f.loc != w.frame.batch.slots[j].loc || m.container != w.views.fields[j].container || !bytes.Equal(w.frame.batch.rawSlices[j], raw) {
			continue
		}
		if e.refs != 0 && !e.ready {
			return
		}
		// Prefer the other entry for eviction on a subsequent miss.
		c.next[set] = byte(slot&1) ^ 1
		e.refs++
		c.pending[c.write] = valueProbe{i, slot}
		c.write++
		return true, e.ready
	}
	// Store only a reference on the first observation. A second match
	// schedules a full scan to establish eligibility.
	slot := i0 + int(c.next[set])
	if c.entries[slot].refs != 0 {
		slot ^= 1
		if c.entries[slot].refs != 0 {
			return
		}
	}
	c.next[set] = byte(slot&1) ^ 1
	c.entries[slot] = valueRow{index: i + 1, position: c.entries[slot].position}
	return
}

func (c *valueMemo) consume(i int) (int, bool) {
	if c == nil || c.read == c.write || c.pending[c.read].index != i {
		return -1, false
	}
	slot := c.pending[c.read].slot
	c.read++
	if c.read == c.write {
		c.read, c.write = 0, 0
	}
	c.entries[slot].refs--
	return slot, c.entries[slot].ready
}

func (c *valueMemo) rememberOutput(w *HTTPRegionWorkspace, i, slot int, acts ragel.ActionFacts, zeroEffects bool, st *ragel.StreamStats, v *PVec2x, p *pendingSpectrum) {
	c.rememberCore(w, i, slot, st, v, p, neutralRankedFieldOutput(w.frame.batch.slots[i].loc, &w.views.fields[i], st, acts, zeroEffects))
}

func (c *valueMemo) rememberCore(w *HTTPRegionWorkspace, i, slot int, st *ragel.StreamStats, v *PVec2x, p *pendingSpectrum, ranked bool) {
	// A preceding behavior suppresses later evidence. In that case a
	// clean projection alone does not prove that the value is neutral.
	// Exclude decoded, anomalous, name-sensitive and context-sensitive
	// values. A high-rank field can resolve a conflict using its live
	// chain words, so never reuse a projection that needs those words.
	if w.context.evidence.Kind != 0 || st.HasDecoded || st.NormLen != 0 || st.QueryPlusDecoded || st.B64Len != 0 ||
		!st.ValidUTF8 || st.Ctrls != 0 || st.NullBytes != 0 || st.Freq['%'] != 0 || st.Freq[':'] != 0 ||
		st.Spaces != 0 || st.WeirdSpaces != 0 || maxParamSlotAttack(v) != 0 {
		return
	}
	if ranked {
		return
	}
	if p != nil && p.n > 0 {
		p.finish(v, st)
	}
	out := c.save(slot)
	out.window = st.SyntaxWindow
	copy(out.prefix[:], v[:88])
}
