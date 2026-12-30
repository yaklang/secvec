//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldpool"
)

// Capacity is measured in scanner lanes, never in input bytes.
var _ [fieldpool.MemoLanes - httpScanLanes]struct{}
var _ [httpScanLanes - fieldpool.MemoLanes]struct{}

type valueMemo struct{ fieldpool.Memo }

func (c *valueMemo) reset() { c.Reset() }
func (c *valueMemo) consume(i int) (int, bool) {
	if c == nil {
		return -1, false
	}
	return c.Consume(i)
}

func (c *valueMemo) lookup(w *HTTPRegionWorkspace, i int, raw []byte) (reserve, hit bool) {
	if len(raw) < 8 || len(raw) > 64 || len(raw) > w.decodeLimit() {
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

	return c.Lookup(i, fieldpool.Key{Location: string(f.loc), Container: m.container, Value: raw}, func(j int) fieldpool.Key {
		return fieldpool.Key{Location: string(w.frame.batch.slots[j].loc), Container: w.views.fields[j].container, Value: w.frame.batch.rawSlices[j]}
	})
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

	if !ranked && p != nil && p.n > 0 {
		p.finish(v, st)
	}
	candidate := fieldpool.Prefix{Window: st.SyntaxWindow}
	copy(candidate.Vector[:], v[:88])
	c.Store(slot, candidate, ranked)
}
