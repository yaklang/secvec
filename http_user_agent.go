//go:build minirehs_regions

package secvec

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/yaklang/minirehs/ragel"
)

// SetUserAgentCache enables worker-local reuse of neutral User-Agent
// projections for ScreenInto and DetectInto. Zero (the default) disables
// reuse. Any successful call discards the previous entries and counters.
// Use separate workspaces per trust domain. Entries include a salted digest
// and model features, never raw text, request decisions or borrowed slices.
func (w *HTTPRegionWorkspace) SetUserAgentCache(entries int) error {
	if w == nil || entries < 0 || entries > 4096 {
		return errors.New("secvec: HTTP workspace and 0..4096 User-Agent entries required")
	}
	if entries == 0 {
		w.agents = nil
		return nil
	}
	c := &userAgentCache{entries: make([]userAgentEntry, entries)}
	if _, err := rand.Read(c.salt[:]); err != nil {
		return err
	}
	w.agents = c
	return nil
}

// UserAgentCacheStats returns cumulative eligible lookups, hits and
// reused field bytes since the last cache reset. HTTPScanStats continues
// to charge all admitted fields and bytes to the same request budgets.
func (w *HTTPRegionWorkspace) UserAgentCacheStats() (lookups, hits, reusedBytes uint64) {
	if w == nil || w.agents == nil {
		return 0, 0, 0
	}
	c := w.agents
	return c.lookups, c.hits, c.reusedBytes
}

type userAgentEntry struct {
	key    [sha256.Size]byte
	length int
	window ragel.SyntaxWindow
	prefix [88]float32
}

type userAgentCache struct {
	entries                    []userAgentEntry
	salt                       [sha256.Size]byte
	lookups, hits, reusedBytes uint64
	// At most one field per request, including on a miss. No other
	// field can replace the pending slot before its batched callback.
	index int
	entry *userAgentEntry
	key   [sha256.Size]byte
}

func (c *userAgentCache) lookup(w *HTTPRegionWorkspace, i int, raw []byte) bool {
	if len(raw) < 24 || len(raw) > 512 || len(raw) > w.decodeLimit() {
		return false
	}
	f := w.frame.batch.slots[i]
	if f.loc != LocHeader || f.name != "user-agent" || len(raw) != len(f.value) {
		return false
	}
	m := &w.views.fields[i]
	if m.component != httpValueOnly || m.broken || m.truncated || m.overflow || m.conflict || m.identifier {
		return false
	}
	c.index = i
	c.lookups++
	// Use a deterministic direct-mapped slot for reproducible hit counts.
	// Compare the entire salted SHA-256 digest, even across replacements.
	sum := sha256.Sum256(raw)
	c.entry = &c.entries[int(binary.LittleEndian.Uint16(sum[:2]))%len(c.entries)]
	var buf [2 * sha256.Size]byte
	copy(buf[:], c.salt[:])
	copy(buf[sha256.Size:], sum[:])
	c.key = sha256.Sum256(buf[:])
	if c.entry.length != len(raw) || c.entry.key != c.key {
		return false
	}
	c.hits++
	c.reusedBytes += uint64(len(raw))
	return true
}

// Call after observing the full lane. An earlier behavior suppresses
// capture for later lanes, so in that case we cannot certify neutrality.
// Exclude every field that could affect decoded metadata, block contextual
// passes, contribute a primitive, or require a live value-model scratch.
func (c *userAgentCache) remember(w *HTTPRegionWorkspace, st *ragel.StreamStats, v *PVec2x) {
	if w.context.evidence.Kind != 0 || st.HasDecoded || st.NormLen != 0 || st.QueryPlusDecoded ||
		!st.ValidUTF8 || st.Ctrls != 0 || st.NullBytes != 0 || st.Freq['%'] != 0 || maxParamSlotAttack(v) != 0 {
		return
	}
	c.entry.length, c.entry.key, c.entry.window = st.BytesTotal, c.key, st.SyntaxWindow
	copy(c.entry.prefix[:], v[:88])
}
