//go:build minirehs_regions

package secvec

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/yaklang/minirehs/ragel"
)

// SetUserAgentCache enables worker-local reuse of the first eligible neutral
// User-Agent (24–512 bytes) for ScreenInto and DetectInto. Both setters
// replace and clear any previous cache. Zero entries disables reuse.
func (w *HTTPRegionWorkspace) SetUserAgentCache(entries int) error {
	return w.setHeaderCache(entries, true)
}

// SetHeaderCache opts into neutral projections of recurring browser metadata
// (8–512 bytes). Only the known negotiation, client hint and fetch metadata
// headers below are eligible. No custom headers, credentials, referrers,
// cookies, request decisions, header text or borrowed slices are stored.
// Use a separate workspace per trust domain. Digests and model features
// can be sensitive and a cache hit may be observable through timing.
func (w *HTTPRegionWorkspace) SetHeaderCache(entries int) error {
	return w.setHeaderCache(entries, false)
}

func (w *HTTPRegionWorkspace) setHeaderCache(entries int, agentOnly bool) error {
	if w == nil || entries < 0 || entries > 4096 {
		return errors.New("secvec: HTTP workspace and 0..4096 header cache entries required")
	}
	if entries == 0 {
		w.headers = nil
		return nil
	}
	c := &headerProjectionCache{entries: make([]headerProjection, entries), agentOnly: agentOnly}
	if _, err := rand.Read(c.salt[:]); err != nil {
		return err
	}
	w.headers = c
	return nil
}

// UserAgentCacheStats returns the User-Agent subset of HeaderCacheStats.
func (w *HTTPRegionWorkspace) UserAgentCacheStats() (lookups, hits, reusedBytes uint64) {
	if w == nil || w.headers == nil {
		return 0, 0, 0
	}
	a := &w.headers.agents
	return a.lookups, a.hits, a.reusedBytes
}

// HeaderCacheStats reports eligible probes, hits and reused payload bytes
// since the last reset. HTTPScanStats still charges all admitted fields
// and bytes to the same request budgets in either cache mode.
func (w *HTTPRegionWorkspace) HeaderCacheStats() (lookups, hits, reusedBytes uint64) {
	if w == nil || w.headers == nil {
		return 0, 0, 0
	}
	c := w.headers
	return c.agents.lookups + c.other.lookups, c.agents.hits + c.other.hits, c.agents.reusedBytes + c.other.reusedBytes
}

type headerProjection struct {
	key            [sha256.Size]byte
	length         int
	zeroSignal     bool
	sparseMode     bool
	detailed, plus bool
	normalized     int
	shape          uint8
	fit            float32
	window         ragel.SyntaxWindow
	prefix         [88]float32
}

type headerProbe struct {
	index int
	entry *headerProjection
	key   [sha256.Size]byte
}

type headerCacheStats struct{ lookups, hits, reusedBytes uint64 }
type headerProjectionCache struct {
	entries         []headerProjection
	salt            [sha256.Size]byte
	agents, other   headerCacheStats
	agentOnly, seen bool
	// The region visitor consumes probes in order. Reserve each direct-
	// mapped bucket until its callback, including on a miss. Collisions
	// in the same batch take the ordinary scan path.
	pending     [64]headerProbe
	read, write int
}

func (c *headerProjectionCache) begin(w *HTTPRegionWorkspace) *headerProjectionCache {
	if c == nil {
		return nil
	}
	c.seen, c.read, c.write = false, 0, 0
	if w.content.mode != ContentOff || w.structure != nil || !w.context.screen || !w.values.filtering || !w.collectWindows || w.refocus || w.audit.contentMin() != 0 {
		return nil
	}
	return c
}

func recurringHeader(name string) bool {
	switch name {
	case "accept", "accept-charset", "accept-encoding", "accept-language", "content-encoding", "content-language", "cache-control", "pragma",
		"sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site", "sec-fetch-user", "upgrade-insecure-requests":
		return true
	}
	return false
}

func (c *headerProjectionCache) lookup(w *HTTPRegionWorkspace, i int, raw []byte) bool {
	if len(raw) < 8 || len(raw) > 512 || len(raw) > w.decodeLimit() || c.write == len(c.pending) {
		return false
	}
	f := &w.frame.batch.slots[i]
	if f.loc != LocHeader || len(raw) != len(f.value) {
		return false
	}
	m := &w.views.fields[i]
	if m.terminalCommand || m.component != httpValueOnly || m.container != httpOpaque || m.broken || m.truncated || m.overflow || m.conflict || m.identifier {
		return false
	}
	agent := f.name == "user-agent"
	if c.agentOnly {
		if c.seen || !agent || len(raw) < 24 {
			return false
		}
		c.seen = true
	} else if !agent && !recurringHeader(f.name) {
		return false
	}

	// A neutral projection from negotiation metadata cannot certify
	// User-Agent scanner evidence for the same bytes. Separate these
	// roles while retaining collision handling inside the pending batch.
	sum := sha256.Sum256(raw)
	entry := &c.entries[int(binary.LittleEndian.Uint16(sum[:2]))%len(c.entries)]
	for j := c.read; j < c.write; j++ {
		if c.pending[j].entry == entry {
			return false
		}
	}
	var buf [2*sha256.Size + 1]byte
	copy(buf[:], c.salt[:])
	copy(buf[sha256.Size:], sum[:])
	if agent {
		buf[2*sha256.Size] = 1
	}
	q := &c.pending[c.write]
	c.write++
	q.index, q.entry, q.key = i, entry, sha256.Sum256(buf[:])
	stats := &c.other
	if agent {
		stats = &c.agents
	}
	stats.lookups++
	if entry.length != len(raw) || entry.key != q.key {
		return false
	}
	// Do not replay a sparse ticket without every demanded fact.
	// A detailed observer of stream statistics needs its own source.
	if entry.zeroSignal && (!w.sparseActive || w.budget.business != nil || i < w.sampling.active ||
		w.probe != nil || w.context.route != nil || w.context.builder != nil ||
		!entry.detailed && w.needsSparseProjection(i)) {
		return false
	}
	if !entry.zeroSignal && !entry.sparseMode && w.sparseActive && (!agent || raw[0] == 'M') {
		return false
	}
	stats.hits++
	stats.reusedBytes += uint64(len(raw))
	return true
}

func (c *headerProjectionCache) consume(i int) *headerProbe {
	if c == nil || c.read == c.write || c.pending[c.read].index != i {
		return nil
	}
	q := &c.pending[c.read]
	c.read++
	if c.read == c.write {
		c.read, c.write = 0, 0
	}
	return q
}

// An earlier behavior suppresses capture for later lanes. In that case
// we cannot certify neutrality. Also exclude any projection that needs
// live decoder or value-model state, or could block a contextual pass.
func (q *headerProbe) remember(w *HTTPRegionWorkspace, st *ragel.StreamStats, v *PVec2x) {
	if w.context.evidence.Kind != 0 || st.HasDecoded || st.NormLen != 0 || st.QueryPlusDecoded || !st.ValidUTF8 || st.Ctrls != 0 || st.NullBytes != 0 || st.Freq['%'] != 0 || maxParamSlotAttack(v) != 0 {
		return
	}
	q.entry.length, q.entry.key, q.entry.zeroSignal, q.entry.sparseMode, q.entry.window = st.BytesTotal, q.key, false, w.sparseActive, st.SyntaxWindow
	copy(q.entry.prefix[:], v[:88])
}

func (q *headerProbe) rememberZeroSignal(w *HTTPRegionWorkspace, n int, shape uint8, fit float32, st *ragel.StreamStats, detail *sparseProjection) {
	if w.context.evidence.Kind != 0 || n <= 0 {
		return
	}
	e := q.entry
	e.length, e.key, e.zeroSignal, e.sparseMode, e.shape, e.fit = n, q.key, true, true, shape, fit
	e.plus, e.normalized, e.window = st.QueryPlusDecoded, st.NormLen, st.SyntaxWindow
	e.detailed = detail != nil
	if detail != nil {
		copy(e.prefix[:], detail.value[:88])
	}
}
