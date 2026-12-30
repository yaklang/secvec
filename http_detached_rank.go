//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
)

// canCommitProjection checks the consumer contract. A request for
// auxiliary products outside this projection is a separate subscription.
func (w *HTTPRegionWorkspace) canCommitProjection(i int, c *projector.Field, limit int) bool {
	b := &w.frame.batch
	m := &w.views.fields[i]
	var reason string
	switch {
	case c.End-c.Start != m.rawWidth:
		reason = "identity"
	case m.rawWidth > limit:
		reason = "width-limit"
	case m.identifier:
		reason = "identifier-role"
	case m.component != httpValueOnly:
		reason = "component"
	case m.broken:
		reason = "malformed"
	case m.conflict:
		reason = "conflict"
	case m.truncated:
		reason = "truncated"
	case m.overflow:
		reason = "overflow"
	case m.noTrack:
		reason = "no-track"
	case m.dotQuote:
		reason = "quoted"
	case m.invalidEscapes != 0:
		reason = "encoding"
	case m.terminalCommand:
		reason = "terminal"
	case m.boundEvent || m.eventCandidate:
		reason = "event"
	case m.argument != 0:
		reason = "argument"
	case m.binding(b.slots[i].name).affectsValue():
		reason = "binding"
	case w.structure != nil:
		reason = "structure"
	case w.semantic != nil:
		reason = "semantic"
	case w.budget.business != nil:
		reason = "business"
	case w.content.mode != ContentOff:
		reason = "content"
	case w.sampling.active != 0:
		reason = "sampling"
	case w.audit.contentMin() != 0:
		reason = "audit"
	case w.forceAllLamps:
		reason = "forced"
	}
	if ragel.WorkEnabled && w.work != nil {
		if reason != "" {
			w.work.add("declined-"+reason, b.slots[i].loc, m.rawWidth)
		} else {
			w.work.add("accepted-ticket", b.slots[i].loc, m.rawWidth)
		}
	}
	return reason == ""
}

type ProjectionStats struct{ Fields, Bytes, Recovered int }

// ProjectionStats counts tickets consumed without a byte lane. It is
// intentionally separate from logical observations and verdicts.
func (w *HTTPRegionWorkspace) ProjectionStats() ProjectionStats { return w.projectionStats }

func (w *HTTPRegionWorkspace) acceptProjection(i int, c *projector.Field) {
	b := &w.frame.batch
	m := &w.views.fields[i]
	var v PVec2x
	model := c.ModelPrefix()
	copy(v[:len(model)], model[:])
	m.capture(c.Relation)
	if ragel.WorkEnabled && w.work != nil {
		w.work.path(i, "field-ticket")
		w.work.add("committed-ticket", b.slots[i].loc, m.rawWidth)
	}
	w.projectionStats.Fields++
	if c.Status != 0 {
		w.projectionStats.Recovered++
	}
	w.projectionStats.Bytes += m.rawWidth
	var win ragel.SyntaxWindow
	if w.collectWindows {
		win = c.Window
	}
	if w.sparseActive && c.Kind == projector.TextField && i >= w.rankUntil && !w.textPeerRanks(i, c) {
		var detail *sparseProjection
		if w.needsSparseProjection(i) {
			detail = &sparseProjection{value: v, window: win}
		}
		w.commitZeroSignalValue(i, m.rawWidth, DimNaturalTextLike+1, .8, nil, nil, detail)
	} else {
		out := ragel.RegionOutput{}
		if slot := w.commitProjectedOutput(i, &v, out, nil, win, nil, false, false, maxParamSlotAttack(&v)); slot >= 0 {
			if w.values.active && !w.values.filtering && w.budget.valueDetails != nil {
				f := b.slots[i]
				w.values.commit(slot, i, &v, f.loc, m, len(f.value), m.rawWidth != len(f.value), &w.values.submitted[m.projectionID-1])
			} else {
				w.values.observeRetainedOutput(slot, i, w, out, &v, nil)
			}
		}
		if w.context.active && w.context.securityReport.active {
			w.context.securityReport.field(b.slots[i], m, &v, nil, ragel.ActionFacts{}, w.engine)
		}
		if w.execution != nil {
			w.traceObservedOutput(i, out, nil)
		}
	}
	if w.trace != nil && c.Normalized != 0 {
		w.trace[i].NormalizedBytes = c.Normalized
	}
	w.audit.fieldOutput(w, i, ragel.RegionOutput{}, &v, nil, nil)
}

// Equal settled data may require independent ranking in the presence of
// a destination or directive. An ordinary phrase can be a ranked operand.
func (w *HTTPRegionWorkspace) textPeerRanks(i int, c *projector.Field) bool {
	b := &w.frame.batch
	if loc := b.slots[i].loc; loc != LocQuery && loc != LocBody {
		return false
	}
	end := i
	rank := false
	for end < len(b.slots) && end-i < httpScanLanes {
		m := &w.views.fields[end]
		if m.projectionID == 0 || end > i && !w.sameValueMode(i, end) {
			break
		}
		q := &b.committed[m.projectionID-1]
		if q.Kind != c.Kind || q.Prefix != c.Prefix || q.Relation != c.Relation {
			break
		}
		name := b.slots[end].name
		rank = rank || m.hasNameUse(name, useRoute|useTarget|useDirective) || len(name) >= 14 && m.nameBinding&bindingBean != 0
		end++
	}
	if rank {
		w.rankUntil = max(end, w.rankUntil)
	}
	return rank
}

// A run occupies the same physical slots as a borrowed scan, but every
// occurrence retains its own prefix, value facts, identity, rank and score.
// Only complete blocks may be claimed ahead of later scalar callbacks.
func (w *HTTPRegionWorkspace) extendCommittedRun(head, i, limit int) int {
	fields := w.views.fields
	b := &w.frame.batch
	stop := i + 1
	for stop < len(fields) && stop-head <= 255 {
		m := &fields[stop]
		if !m.repeatsProjection || m.projectionID == 0 || !w.sameValueMode(head, stop) || !w.canCommitProjection(stop, &b.committed[m.projectionID-1], limit) {
			break
		}
		stop++
	}
	extra := stop - i - 1
	if stop != len(fields) {
		extra -= extra % httpScanLanes
	}
	for j := i + 1; j <= i+extra; j++ {
		fields[j].committedProjection = true
	}
	fields[head].extraCopies = uint8(extra)
	return extra
}
