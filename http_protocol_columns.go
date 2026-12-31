//go:build minirehs_regions

package secvec

import (
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// HTTPProtocolColumn describes a submitted physical role independently of
// parameter selection. Distinct and Controls count different symbols, not
// the number of occurrences. It is not an admission or a security verdict.
type HTTPProtocolColumn struct {
	Column                                      plans.ProtocolColumn
	Start, End, Bytes, Distinct, Controls, High int
	Status                                      ragel.GrammarStatus
	Discontinuous, Reused                       bool
}

type protocolColumnEntry struct {
	key        [4]uint64
	length     int
	prefix     [4]int
	zeroSignal bool
}
type protocolColumnCache struct {
	entries        [3]protocolColumnEntry
	stats          headerCacheStats
	emit           func(HTTPProtocolColumn)
	acceptEnvelope func(ragel.MachineField)
}

// ObserveProtocolColumns binds a read-only summary sink. Resetting the
// subscription discards its memo. The physical header and the logical
// entity use different scopes, even for equal content. This subscription
// never enables the header cache or a second field scan.
func (w *HTTPRegionWorkspace) ObserveProtocolColumns(emit func(HTTPProtocolColumn)) {
	w.protocolMemo = nil
	if emit == nil {
		return
	}
	p := &protocolColumnCache{emit: emit}
	p.acceptEnvelope = p.entity
	w.protocolMemo = p
}

func (w *HTTPRegionWorkspace) ProtocolColumnStats() (lookups, hits, reusedBytes uint64) {
	if w == nil || w.protocolMemo == nil {
		return
	}
	q := w.protocolMemo.stats
	return q.lookups, q.hits, q.reusedBytes
}
func (p *protocolColumnCache) entity(f ragel.MachineField) {
	if f.Raw.Bytes != 0 {
		p.observe(plans.EntityColumn, &f.FieldFacts, f.Discontinuous)
	}
}
func (p *protocolColumnCache) field(f *FieldResult) {
	// Plain entities are already exactly one physical role. Reuse its
	// committed statistics. Only a field-structured body has an envelope.
	if f.Identity.Part == plans.FlowBody && f.Role == plans.Body {
		p.observe(plans.EntityColumn, &f.Facts, f.Identity.Discontinuous)
		return
	}
	if f.Identity.Part != plans.FlowHeaderValue {
		return
	}
	switch f.Identity.Property.Role {
	case plans.HeaderUserAgent:
		p.observe(plans.AgentColumn, &f.Facts, f.Identity.Discontinuous)
	case plans.HeaderOrigin:
		p.observe(plans.OriginColumn, &f.Facts, f.Identity.Discontinuous)
	}
}
func (p *protocolColumnCache) observe(l plans.ProtocolColumn, f *ragel.FieldFacts, gap bool) {
	c := HTTPProtocolColumn{Column: l, Start: f.RawStart, End: f.RawEnd, Bytes: f.Raw.Bytes, Discontinuous: gap, Status: f.Status | f.Raw.Status | f.Raw.Delivery}
	key := f.Raw.Mask
	// Only the exact set of observed symbols and its width are needed by
	// these reductions. Never infer equality of payloads from this key.
	var local protocolColumnEntry
	e := &local
	if !gap && c.Status == 0 && c.Bytes > 0 && c.Bytes <= l.ReuseLimit() && c.Bytes == c.End-c.Start {
		p.stats.lookups++
		e = &p.entries[l]
		if e.length == c.Bytes && e.key == key {
			c.Reused = true
			p.stats.hits++
			p.stats.reusedBytes += uint64(c.Bytes)
		}
	}
	if !c.Reused {
		e.length, e.key = c.Bytes, key
		for i, n := range key {
			e.prefix[i] = bits.OnesCount64(n)
		}
		e.zeroSignal = key[0]&0xffffffff == 0 && key[1]>>63 == 0
	}
	c.High = e.prefix[2] + e.prefix[3]
	c.Distinct = c.High + e.prefix[0] + e.prefix[1]
	if !e.zeroSignal {
		c.Controls = bits.OnesCount32(uint32(key[0])) + int(key[1]>>63)
	}
	p.emit(c)
}
