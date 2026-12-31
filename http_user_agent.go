//go:build minirehs_regions

package secvec

import (
	"math"

	"errors"

	"github.com/yaklang/secvec/plans"
)

// SetUserAgentCache enables worker-local reuse of the first eligible neutral
// User-Agent (24–512 bytes) for ScreenInto and DetectInto. Both setters
// replace and clear any previous cache. Zero entries disables reuse.
func (w *HTTPRegionWorkspace) SetUserAgentCache(entries int) error {
	return w.setHeaderCache(entries, true)
}

// SetHeaderCache opts into neutral scalar reductions of recurring browser metadata
// (8–512 bytes). Only the known negotiation, client hint and fetch metadata
// headers below are eligible. No custom headers, credentials, referrers,
// cookies, request decisions, header text or borrowed slices are stored.
// Use a separate workspace per trust domain. Model features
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

// The cached outputs are two pure reductions of a committed model prefix.
// Even a hit requires the complete subscription, the same property identity
// and bitwise equality of every input. Neither a raw spelling nor a digest
// can grant a hit. The ranker and all context-sensitive policies still run.
type headerProjection struct {
	prefix         [88]float32
	length         int
	epoch          uint64
	role           uint16
	priority, risk float32
}
type headerCacheStats struct{ lookups, hits, reusedBytes uint64 }
type headerProjectionCache struct {
	entries         []headerProjection
	epoch           uint64
	agents, other   headerCacheStats
	agentOnly, seen bool
}

func (c *headerProjectionCache) begin(w *HTTPRegionWorkspace) *headerProjectionCache {
	if c == nil || w.content.mode != ContentOff || w.structure != nil || !w.context.screen || !w.values.filtering || !w.collectWindows || w.refocus || w.audit.contentMin() != 0 {
		return nil
	}
	c.epoch++
	if c.epoch == 0 {
		clear(c.entries)
		c.epoch++
	}
	c.seen = false
	return c
}
func (e *headerProjection) samePrefix(v *PVec2x) bool {
	for i, n := range e.prefix {
		if math.Float32bits(n) != math.Float32bits(v[i]) {
			return false
		}
	}
	return true
}
func (c *headerProjectionCache) reduce(w *HTTPRegionWorkspace, field *FieldResult, v *PVec2x) (headerScore, bool) {
	if c == nil || v == nil || field.Identity.Discontinuous || field.State != FieldReady && field.State != FieldConstant {
		return headerScore{}, false
	}
	p := field.Identity.Property
	n := field.Facts.Raw.Bytes
	if p.ID == 0 || n < 8 || n > 512 || n > w.budget.decodeBytes && w.budget.decodeBytes > 0 || w.budget.maxBytes > 0 && n > w.budget.maxBytes-w.budget.used ||
		w.budget.maxFields > 0 && len(w.frame.batch.slots) >= w.budget.maxFields {
		return headerScore{}, false
	}
	stats := &c.other
	switch p.Role {
	case plans.HeaderUserAgent:
		if c.seen || c.agentOnly && n < 24 {
			return headerScore{}, false
		}
		c.seen = true
		stats = &c.agents
	case plans.HeaderAccept, plans.HeaderAcceptLanguage, plans.HeaderFetchMode, plans.HeaderBrowser, plans.HeaderNegotiation:
		if c.agentOnly {
			return headerScore{}, false
		}
	default:
		return headerScore{}, false
	}
	entry := &c.entries[int(p.ID)%len(c.entries)]
	// A second value in the same message cannot evict the first claim.
	if entry.epoch == c.epoch {
		return headerScore{}, false
	}
	entry.epoch = c.epoch
	stats.lookups++
	f := &field.Facts.Raw
	if field.Facts.Status != 0 || field.Spelling.Sampled || field.Spelling.Reduced || field.Signals.Callback ||
		f.Mask[0]&0xffffffff != 0 || f.ContainsByte('%') || f.ContainsByte('\\') || f.Mask[2]|f.Mask[3] != 0 || f.Mask[1]>>63 != 0 {
		return headerScore{}, false
	}
	if entry.role == p.ID && entry.length == n && entry.samePrefix(v) {
		stats.hits++
		stats.reusedBytes += uint64(n)
		return headerScore{entry.risk, entry.priority}, true
	}
	risk := maxParamSlotAttack(v)
	score := headerScore{risk, httpRegionScore(v, risk)}
	if score.priority == 0 && w.values.column.relation.kind == 0 {
		entry.role = p.ID
		entry.length = n
		entry.risk, entry.priority = score.risk, score.priority
		copy(entry.prefix[:], v[:88])
	}
	return score, true
}

type headerScore struct{ risk, priority float32 }
