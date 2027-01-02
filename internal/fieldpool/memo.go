//go:build minirehs_regions

package fieldpool

import (
	"bytes"
	"encoding/binary"
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
)

// Two candidates per bucket. Byte comparisons use the current frame,
// so no raw value, digest or field name needs to survive the request.
const (
	sets      = 256
	MemoLanes = 8
	pageSize  = 32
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

// Prefix stores detached coordinates and a syntax window.
type Prefix struct {
	Vector [88]float32
	Window ragel.SyntaxWindow
}

// Memo is a two-way table of pinned projections for a single frame.
// A row identifies a source by ordinal only. The frame owns its identity.
type Memo struct {
	entries     [2 * sets]valueRow
	next        [sets]byte
	pending     [MemoLanes]valueProbe
	read, write int
	count       uint16
	pages       [2 * sets / pageSize]*[pageSize]Prefix
}

// Keep capacity for the worker, but clear every populated prefix and
// all request-derived metadata, including entries evicted by collisions.
func (c *Memo) Reset() {
	for i := 0; i < int(c.count); i += pageSize {
		clear(c.pages[i/pageSize][:min(pageSize, int(c.count)-i)])
	}
	clear(c.entries[:])
	clear(c.next[:])
	clear(c.pending[:])
	c.read, c.write, c.count = 0, 0, 0
}

// Reserve storage only after establishing that the value is neutral.
// A small repeated vocabulary consumes a single page even when its
// keys are distributed across the whole table.
func (c *Memo) save(slot int) *Prefix {
	e := &c.entries[slot]
	if e.position == 0 {
		c.count++
		e.position = c.count
		page := (c.count - 1) / pageSize
		if c.pages[page] == nil {
			c.pages[page] = new([pageSize]Prefix)
		}
	}
	e.ready = true
	return c.prefix(slot)
}

func (c *Memo) prefix(slot int) *Prefix {
	i := c.entries[slot].position - 1
	return &c.pages[i/pageSize][i%pageSize]
}

// Bucket selects candidate rows only. An invalid width has no bucket.
func Bucket(raw []byte) int {
	if len(raw) < 8 || len(raw) > 64 {
		return -1
	}
	h := binary.LittleEndian.Uint64(raw) ^ bits.RotateLeft64(binary.LittleEndian.Uint64(raw[len(raw)-8:]), 23)
	return int(((h ^ uint64(len(raw))) * 0x9e3779b97f4a7c15) >> 56)
}

// Key borrows its spelling only during Lookup. A match requires the
// entire spelling and the same location and container semantics.
type Key struct {
	Location  string
	Container uint8
	Value     []byte
}

func (k Key) equal(b Key) bool {
	return k.Location == b.Location && k.Container == b.Container && bytes.Equal(k.Value, b.Value)
}

// Lookup pins a prior field only after comparing its complete key.
// Only ordinals survive this call, never the callback or borrowed keys.
func (c *Memo) Lookup(i int, key Key, prior func(int) Key) (reserve, hit bool) {
	set := Bucket(key.Value)
	if i < 0 || set < 0 || prior == nil || c.write == len(c.pending) {
		return
	}
	i0 := 2 * set
	for slot := i0; slot < i0+2; slot++ {
		e := &c.entries[slot]
		j := e.index - 1
		if j < 0 || !key.equal(prior(j)) {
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

// Consume releases a pin only at its declared delivery position.
func (c *Memo) Consume(i int) (int, bool) {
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

// Waiting reports whether the next pending reservation belongs to i.
func (c *Memo) Waiting(i int) bool {
	return c != nil && c.read < c.write && c.pending[c.read].index == i
}

// Row exposes a copy of a committed prefix and its outstanding pins.
func (c *Memo) Row(slot int) (value Prefix, refs int, ready bool) {
	if slot < 0 || slot >= len(c.entries) {
		return
	}
	e := &c.entries[slot]
	if e.ready {
		value = *c.prefix(slot)
	}
	return value, int(e.refs), e.ready
}

// Store retains an independent projection. live indicates that resolution
// still depends on the originating field and forbids sharing.
func (c *Memo) Store(slot int, value Prefix, live bool) {
	if live || slot < 0 || slot >= len(c.entries) {
		return
	}
	*c.save(slot) = value
}

// Status is independent of field lifetime and includes empty, retained
// pages. It is intended for offline lifecycle checks after Reset.
type Status struct {
	Capacity, Pages, Occupied  int
	MetadataClear, ValuesClear bool
}

func (c *Memo) Status() Status {
	if c == nil {
		return Status{MetadataClear: true, ValuesClear: true}
	}
	s := Status{Capacity: len(c.entries), Occupied: int(c.count), MetadataClear: *c == (Memo{pages: c.pages}), ValuesClear: true}
	for _, page := range c.pages {
		if page != nil {
			s.Pages++
			if *page != ([pageSize]Prefix{}) {
				s.ValuesClear = false
			}
		}
	}
	return s
}
