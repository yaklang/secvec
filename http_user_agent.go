//go:build minirehs_regions

package secvec

import (
	"crypto/rand"
	"crypto/sha256"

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
