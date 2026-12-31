//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"math"
)

// The ranker reads exactly the occupied prefix and the scalar priority.
// All occurrence data (including policy, name, span, ordinal and witness)
// is delivered even on equality. No projection or source is recovered
// from a neighbouring field.
type rankInputKey struct {
	prefix    [88]uint32
	priority  uint32
	location  ParamLocation
	container uint8
	width     int
	eligible  bool
	sparse    bool
}

func inputForRank(loc ParamLocation, m *httpFieldMeta, v *PVec2x, priority float32) (k rankInputKey) {
	k.location, k.container, k.width = loc, m.container, m.rawWidth
	if m.component != httpValueOnly || m.identifier || m.broken || m.truncated || m.conflict || m.overflow || m.argument != 0 || m.dotQuote || m.quotedRecord || m.noTrack || m.cookieFragment || m.rawWidth <= 0 || m.valueWidth > 0 && m.valueWidth != m.rawWidth {
		return
	}
	k.eligible = true
	k.priority = math.Float32bits(priority)
	for i := range k.prefix {
		k.prefix[i] = math.Float32bits(v[i])
	}
	return
}

const rankDeliveryGroup = 8
const rankDeliveryLimit = 256

// Fences cannot be crossed with an outstanding scalar or a broken field.
// A partially filled group is visible only at an explicit final boundary.
func rankExtent(first, stop int, final bool) int {
	end := min(stop, first+rankDeliveryLimit)
	if !final || stop > end {
		end -= end % rankDeliveryGroup
	}
	return max(first, end)
}

type rankRun struct {
	key          rankInputKey
	first, count int
	score        float32
}
type rankCommit struct {
	Part                    ragel.FlowPart
	Index, Width            int
	Scalar, Shared, Grammar bool
}

func (r *rankRun) accepts(k rankInputKey, first, index int) bool {
	return first <= r.first && index == r.first+r.count && r.count > 0 && index < rankExtent(r.first, index+1, true) && k.eligible && k == r.key
}

func (r *rankRun) deliver(ranker *HTTPRegionRanker, src *PVec2x, k rankInputKey, priority float32, index int) (float32, bool) {
	if r.accepts(k, 0, index) {
		r.count++
		return r.score, true
	}
	r.key = k
	r.first, r.count = index, 1
	if k.sparse {
		r.score = ranker.sparsePriority(src[:88], priority)
	} else {
		r.score = rankFieldPrefix(ranker, src, priority, nil, nil)
	}
	return r.score, false
}

func (w *HTTPRegionWorkspace) rankDelivered(res *FieldResult, idx int, loc ParamLocation, m *httpFieldMeta, v *PVec2x, priority float32) (float32, bool) {
	stats := &w.frame.batch.stats
	st := &w.emitSt
	part := res.Identity.Part
	field := &res.Facts
	t := classifyTerminal(field.Raw.Terminal)
	single := res.State == FieldConstant || res.State == FieldEmpty || field.Raw.HasTerminal && t.decimal() && !res.Identity.Discontinuous && res.State == FieldReady
	// Framing properties are submitted in place, outside the value batches.
	// They still run the model and independent protocol policies.
	direct := single || part == plans.FlowHeaderValue || part == plans.FlowTarget
	var score float32
	ev := rankCommit{Part: part, Index: idx, Width: field.Raw.Bytes, Scalar: single, Grammar: field.Raw.Islands != 0 || field.Raw.Boundaries != 0 || field.Raw.Groups != 0}
	// A sparse product is an alternative representation of a complete
	// rank input. Incomplete coordinates must never enter either representation.
	sparse := !direct && w.sparseActive && w.ranker != nil && len(w.ranker.sparseZero) != 0 &&
		res.State == FieldReady && res.Projection.Complete() && directReceipt(res, true) &&
		field.Status == 0 && field.Derived.Transform == 0 && !res.Spelling.Sampled && !m.truncated && !m.conflict
	if direct {
		if single {
			stats.ScalarFields++
		}
		st.ranks = rankRun{}
		score = rankFieldPrefix(w.ranker, v, priority, nil, nil)
	} else {
		k := inputForRank(loc, m, v, priority)
		k.sparse = sparse
		if stats.BatchedFields%rankDeliveryGroup == 0 {
			stats.PayloadBatches++
		}
		score, ev.Shared = st.ranks.deliver(w.ranker, v, k, priority, stats.BatchedFields)
		stats.BatchedFields++
	}
	if w.onRankCommit != nil {
		w.onRankCommit(ev)
	}
	return score, sparse
}
